<?php

declare(strict_types=1);

require_once __DIR__ . '/../src/Database.php';
require_once __DIR__ . '/../src/TotpService.php';
require_once __DIR__ . '/../src/IpIntelligenceService.php';
require_once __DIR__ . '/../src/DmarcReportDTO.php';
require_once __DIR__ . '/../src/NotificationService.php';
require_once __DIR__ . '/../src/DmarcAnalyzer.php';
require_once __DIR__ . '/../src/ImapFetcherService.php';
require_once __DIR__ . '/../src/ReportRepository.php';
require_once __DIR__ . '/../src/WebmailAuthService.php';

use App\Database;
use App\DmarcAnalyzer;
use App\ImapFetcherService;
use App\IpIntelligenceService;
use App\NotificationService;
use App\ReportRepository;
use App\TotpService;
use App\WebmailAuthService;

$pdo = Database::getConnection();
$analyzer = new DmarcAnalyzer($pdo);
$imapService = new ImapFetcherService($pdo, $analyzer);
$notifier = new NotificationService($pdo);
$repo = new ReportRepository($pdo);
$webmailAuth = new WebmailAuthService();

// =====================================================================
// ENDPOINT STREAMINGU POSTĘPU POBIERANIA WIADOMOŚCI IMAP (NDJSON / AJAX)
// =====================================================================
if (isset($_GET['ajax_sync'])) {
    @set_time_limit(300);
    @ini_set('zlib.output_compression', '0');
    @ini_set('implicit_flush', '1');
    while (ob_get_level() > 0) {
        @ob_end_flush();
    }

    header('Content-Type: application/x-ndjson; charset=utf-8');
    header('Cache-Control: no-cache, no-store, must-revalidate');
    header('X-Accel-Buffering: no');

    $emitProgress = static function (array $payload): void {
        echo json_encode($payload, JSON_UNESCAPED_UNICODE) . "\n";
        if (ob_get_level() > 0) {
            @ob_flush();
        }
        @flush();
    };

    $mode = (string) ($_GET['ajax_sync'] ?? 'all');
    $accountId = isset($_GET['account_id']) ? (int) $_GET['account_id'] : 0;

    try {
        if ($mode === 'single' && $accountId > 0) {
            $res = $imapService->syncSingleAccount($accountId, true, static function (array $ev) use ($emitProgress): void {
                $emitProgress([
                    'type' => 'progress',
                    'stage' => $ev['stage'] ?? 'fetching',
                    'message' => $ev['message'] ?? 'Pobieranie...',
                    'account_index' => 1,
                    'account_total' => 1,
                    'account_name' => $ev['account_name'] ?? '',
                    'current' => (int) ($ev['current'] ?? 0),
                    'total' => (int) ($ev['total'] ?? 0),
                    'imported' => (int) ($ev['imported'] ?? 0),
                    'duplicates' => (int) ($ev['duplicates'] ?? 0),
                ]);
            });

            if ($res['error'] !== null) {
                $emitProgress([
                    'type' => 'done',
                    'ok' => false,
                    'message' => 'Błąd pobierania poczty: ' . $res['error'],
                    'messages_scanned' => $res['messages_scanned'],
                    'imported' => $res['imported'],
                    'duplicates' => $res['duplicates'],
                    'errors' => [$res['error']],
                ]);
            } else {
                $emitProgress([
                    'type' => 'done',
                    'ok' => true,
                    'message' => "Synchronizacja zakończona: przeskanowano {$res['messages_scanned']} wiadomości, dodano nowych raportów: {$res['imported']}, duplikatów: {$res['duplicates']}.",
                    'messages_scanned' => $res['messages_scanned'],
                    'imported' => $res['imported'],
                    'duplicates' => $res['duplicates'],
                    'errors' => [],
                ]);
            }
        } else {
            $res = $imapService->syncAllActiveAccounts(static function (array $ev) use ($emitProgress): void {
                $emitProgress([
                    'type' => 'progress',
                    'stage' => $ev['stage'] ?? 'fetching',
                    'message' => $ev['message'] ?? 'Pobieranie...',
                    'account_index' => (int) ($ev['account_index'] ?? 1),
                    'account_total' => (int) ($ev['account_total'] ?? 1),
                    'account_name' => $ev['account_name'] ?? '',
                    'current' => (int) ($ev['current'] ?? 0),
                    'total' => (int) ($ev['total'] ?? 0),
                    'imported' => (int) ($ev['total_imported'] ?? $ev['imported'] ?? 0),
                    'duplicates' => (int) ($ev['total_duplicates'] ?? $ev['duplicates'] ?? 0),
                ]);
            });

            $emitProgress([
                'type' => 'done',
                'ok' => $res['errors'] === [],
                'message' => "Zsynchronizowano kont: {$res['accounts']} • Przeskanowano maili: {$res['messages_scanned']} • Nowe raporty: {$res['imported']} • Duplikaty: {$res['duplicates']}",
                'messages_scanned' => $res['messages_scanned'],
                'imported' => $res['imported'],
                'duplicates' => $res['duplicates'],
                'errors' => $res['errors'],
            ]);
        }
    } catch (\Throwable $e) {
        $emitProgress([
            'type' => 'done',
            'ok' => false,
            'message' => 'Błąd krytyczny synchronizacji: ' . $e->getMessage(),
            'messages_scanned' => 0,
            'imported' => 0,
            'duplicates' => 0,
            'errors' => [$e->getMessage()],
        ]);
    }
    exit;
}

// =====================================================================
// ENDPOINT AUTORYZACJI WEBMAILA (CYBER_FOLKS ROUNDCUBE + 2FA)
// =====================================================================
if (isset($_GET['ajax_webmail_auth'])) {
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-cache, no-store, must-revalidate');

    $rawInput = file_get_contents('php://input');
    $jsonBody = is_string($rawInput) && $rawInput !== '' ? json_decode($rawInput, true) : null;
    $input = is_array($jsonBody) ? $jsonBody : $_POST;

    $step = (string) $_GET['ajax_webmail_auth'];
    $accountId = (int) ($input['account_id'] ?? 0);
    $acc = $accountId > 0 ? $imapService->getAccountById($accountId) : null;

    if ($acc === null) {
        echo json_encode(['status' => 'error', 'message' => 'Nie znaleziono wybranego konta IMAP.'], JSON_UNESCAPED_UNICODE);
        exit;
    }

    if ($step === 'step1') {
        $webmailUrl = trim((string) ($input['webmail_url'] ?? ''));
        if ($webmailUrl === '') {
            $webmailUrl = trim((string) ($acc['webmail_url'] ?? ''));
        }
        $username = trim((string) ($input['username'] ?? (string) $acc['username']));
        $password = (string) ($input['password'] ?? '');
        if ($password === '') {
            $password = (string) ($acc['password'] ?? '');
        }
        $totpSecret = (string) ($acc['totp_secret'] ?? '');

        if ($webmailUrl !== '' && $webmailUrl !== trim((string) ($acc['webmail_url'] ?? ''))) {
            $updUrlStmt = $pdo->prepare('UPDATE mail_accounts SET webmail_url = :wm WHERE id = :id');
            $updUrlStmt->execute([':wm' => $webmailUrl, ':id' => $accountId]);
        }

        $res = $webmailAuth->startLogin($webmailUrl, $username, $password, $totpSecret);
        if (($res['status'] ?? '') === 'authenticated') {
            $pubIp = WebmailAuthService::getCurrentPublicIp(0);
            Database::setSetting($pdo, 'webmail_auth_at_' . $accountId, (string) time());
            if ($pubIp !== '') {
                Database::setSetting($pdo, 'webmail_auth_ip_' . $accountId, $pubIp);
            }
            $stmt = $pdo->prepare('UPDATE mail_accounts SET mfa_required_alert = 0, last_sync_status = :st WHERE id = :id');
            $stmt->execute([
                ':st' => 'Webmail autoryzowany (IP' . ($pubIp !== '' ? " {$pubIp}" : '') . ' odblokowane na 24h)',
                ':id' => $accountId,
            ]);
        }
        echo json_encode($res, JSON_UNESCAPED_UNICODE);
        exit;
    }

    if ($step === 'step2') {
        $sessionId = (string) ($input['session_id'] ?? '');
        $code = (string) ($input['code'] ?? '');
        $res = $webmailAuth->submitTwoFactor($sessionId, $code);
        if (($res['status'] ?? '') === 'authenticated') {
            $pubIp = WebmailAuthService::getCurrentPublicIp(0);
            Database::setSetting($pdo, 'webmail_auth_at_' . $accountId, (string) time());
            if ($pubIp !== '') {
                Database::setSetting($pdo, 'webmail_auth_ip_' . $accountId, $pubIp);
            }
            $stmt = $pdo->prepare('UPDATE mail_accounts SET mfa_required_alert = 0, last_sync_status = :st WHERE id = :id');
            $stmt->execute([
                ':st' => 'Webmail 2FA autoryzowany (IP' . ($pubIp !== '' ? " {$pubIp}" : '') . ' odblokowane na 24h)',
                ':id' => $accountId,
            ]);
        }
        echo json_encode($res, JSON_UNESCAPED_UNICODE);
        exit;
    }

    if ($step === 'refresh_totp') {
        $secret = trim((string) ($acc['totp_secret'] ?? ''));
        if ($secret === '') {
            echo json_encode(['ok' => false, 'message' => 'Brak zapisanego klucza TOTP (Base32) dla tego konta.'], JSON_UNESCAPED_UNICODE);
            exit;
        }
        try {
            echo json_encode([
                'ok' => true,
                'code' => TotpService::generateCode($secret),
                'remaining_seconds' => TotpService::getRemainingSeconds(),
            ], JSON_UNESCAPED_UNICODE);
        } catch (\Throwable $e) {
            echo json_encode(['ok' => false, 'message' => $e->getMessage()], JSON_UNESCAPED_UNICODE);
        }
        exit;
    }

    echo json_encode(['status' => 'error', 'message' => 'Nieznana akcja Webmaila.'], JSON_UNESCAPED_UNICODE);
    exit;
}


$flashSuccess = null;
$flashErrors = [];

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $action = $_POST['action'] ?? '';

    if ($action === 'upload' && isset($_FILES['dmarc_files'])) {
        $result = $analyzer->importUploadedFiles($_FILES['dmarc_files']);
        $parts = [];
        if ($result['imported'] > 0) {
            $parts[] = "Zaimportowano nowych raportów: {$result['imported']}";
        }
        if ($result['duplicates'] > 0) {
            $parts[] = "Pominięto duplikaty: {$result['duplicates']}";
        }
        if ($parts !== []) {
            $flashSuccess = implode(' • ', $parts);
        } elseif ($result['errors'] === []) {
            $flashSuccess = 'Brak nowych raportów do dodania.';
        }
        $flashErrors = $result['errors'];
    } elseif ($action === 'delete_day' && isset($_POST['date'])) {
        $repo->deleteDay((string) $_POST['date']);
        $flashSuccess = 'Usunięto wszystkie raporty z dnia ' . htmlspecialchars((string) $_POST['date'], ENT_QUOTES, 'UTF-8') . '.';
    } elseif ($action === 'delete_report' && isset($_POST['report_id'])) {
        $repo->deleteReport((int) $_POST['report_id']);
        $flashSuccess = 'Usunięto wybrany raport.';
    } elseif ($action === 'add_mail_account') {
        $imapService->addAccount($_POST);
        $flashSuccess = 'Dodano konto pocztowe IMAP. Możesz teraz przetestować połączenie przyciskiem synchronizacji.';
    } elseif ($action === 'submit_mfa_code' && isset($_POST['account_id'])) {
        $mfaAccId = (int) $_POST['account_id'];
        $mfaCode = (string) ($_POST['mfa_code'] ?? '');
        $mfaRes = $imapService->submitManualMfaCode($mfaAccId, $mfaCode);
        if ($mfaRes['ok']) {
            $flashSuccess = $mfaRes['message'];
            if (isset($_POST['sync_immediately']) && $_POST['sync_immediately'] === '1') {
                $syncRes = $imapService->syncSingleAccount($mfaAccId);
                if ($syncRes['error'] !== null) {
                    $flashErrors[] = 'Błąd pobierania po odświeżeniu MFA: ' . $syncRes['error'];
                } else {
                    $flashSuccess .= " Pobrano raporty (przeskanowano: {$syncRes['messages_scanned']}, nowe: {$syncRes['imported']}, duplikaty: {$syncRes['duplicates']}).";
                }
            }
        } else {
            $flashErrors[] = $mfaRes['message'];
        }
    } elseif ($action === 'edit_mail_account' && isset($_POST['account_id'])) {
        $editId = (int) $_POST['account_id'];
        $existingAcc = $imapService->getAccountById($editId);
        if ($existingAcc === null) {
            $flashErrors[] = 'Nie znaleziono wybranego konta pocztowego IMAP.';
        } else {
            $imapService->updateAccount($editId, $_POST);
            $flashSuccess = 'Zaktualizowano konto pocztowe IMAP.';
        }
    } elseif ($action === 'clear_notifications') {
        Database::setSetting($pdo, 'notify_enabled', '0');
        Database::setSetting($pdo, 'notify_recipient', '');
        Database::setSetting($pdo, 'smtp_host', '');
        Database::setSetting($pdo, 'smtp_port', '465');
        Database::setSetting($pdo, 'smtp_encryption', 'ssl');
        Database::setSetting($pdo, 'smtp_username', '');
        Database::setSetting($pdo, 'smtp_password', '');
        Database::setSetting($pdo, 'smtp_from_email', '');
        Database::setSetting($pdo, 'smtp_from_name', 'DMARC Vision Alert');
        $flashSuccess = 'Wyczyszczono konfigurację konta powiadomień e-mail.';
    } elseif ($action === 'sync_account' && isset($_POST['account_id'])) {
        $syncRes = $imapService->syncSingleAccount((int) $_POST['account_id']);
        if ($syncRes['error'] !== null) {
            $flashErrors[] = 'Błąd pobierania poczty: ' . $syncRes['error'];
        } else {
            $flashSuccess = "Synchronizacja zakończona: przeskanowano {$syncRes['messages_scanned']} wiadomości, dodano nowych raportów: {$syncRes['imported']}, duplikatów: {$syncRes['duplicates']}.";
        }
    } elseif ($action === 'sync_all_accounts') {
        $syncRes = $imapService->syncAllActiveAccounts();
        $flashSuccess = "Zsynchronizowano kont: {$syncRes['accounts']} • Przeskanowano maili: {$syncRes['messages_scanned']} • Nowe raporty: {$syncRes['imported']} • Duplikaty: {$syncRes['duplicates']}";
        $flashErrors = $syncRes['errors'];
    } elseif ($action === 'toggle_account' && isset($_POST['account_id'])) {
        $imapService->toggleAccount((int) $_POST['account_id']);
        $flashSuccess = 'Zmieniono status aktywności konta pocztowego.';
    } elseif ($action === 'delete_account' && isset($_POST['account_id'])) {
        $imapService->deleteAccount((int) $_POST['account_id']);
        $flashSuccess = 'Usunięto konto pocztowe z ustawień.';
    } elseif ($action === 'save_schedule') {
        $interval = max(0, (int) ($_POST['sync_interval_minutes'] ?? 10));
        if ($interval > 0 && $interval < 10) {
            $interval = 10;
        }
        Database::setSetting($pdo, 'sync_interval_minutes', (string) $interval);
        $flashSuccess = $interval === 0
            ? 'Wyłączono automatyczne pobieranie poczty w tle.'
            : "Zapisano harmonogram: automatyczne pobieranie co {$interval} min.";
    } elseif ($action === 'save_notifications') {
        $notifyEnabled = isset($_POST['notify_enabled']) ? '1' : '0';
        $notifyCritical = isset($_POST['notify_on_critical']) ? '1' : '0';
        $notifyWarning = isset($_POST['notify_on_warning']) ? '1' : '0';

        Database::setSetting($pdo, 'notify_enabled', $notifyEnabled);
        Database::setSetting($pdo, 'notify_recipient', trim((string) ($_POST['notify_recipient'] ?? '')));
        Database::setSetting($pdo, 'notify_on_critical', $notifyCritical);
        Database::setSetting($pdo, 'notify_on_warning', $notifyWarning);
        Database::setSetting($pdo, 'smtp_host', trim((string) ($_POST['smtp_host'] ?? '')));
        Database::setSetting($pdo, 'smtp_port', (string) max(1, (int) ($_POST['smtp_port'] ?? 465)));
        Database::setSetting($pdo, 'smtp_encryption', in_array($_POST['smtp_encryption'] ?? '', ['ssl', 'tls', 'none'], true) ? $_POST['smtp_encryption'] : 'ssl');
        Database::setSetting($pdo, 'smtp_username', trim((string) ($_POST['smtp_username'] ?? '')));
        if (isset($_POST['smtp_password']) && $_POST['smtp_password'] !== '') {
            Database::setSetting($pdo, 'smtp_password', (string) $_POST['smtp_password']);
        }
        Database::setSetting($pdo, 'smtp_from_email', trim((string) ($_POST['smtp_from_email'] ?? '')));
        Database::setSetting($pdo, 'smtp_from_name', trim((string) ($_POST['smtp_from_name'] ?? 'DMARC Vision Alert')));

        if (isset($_POST['test_notification'])) {
            $currentCfg = Database::getAllSettings($pdo);
            $testMail = $notifier->sendTestNotification($currentCfg);
            if ($testMail['ok']) {
                $flashSuccess = 'Zapisano ustawienia powiadomień. ' . $testMail['message'];
            } else {
                $flashErrors[] = $testMail['message'];
            }
        } else {
            $flashSuccess = 'Zapisano konfigurację modułu powiadomień e-mail.';
        }
    }
}

$view = (string) ($_GET['view'] ?? 'dashboard');
$selectedReportId = isset($_GET['report_id']) ? (int) $_GET['report_id'] : null;
$selectedReport = null;

if ($selectedReportId !== null && $selectedReportId > 0) {
    $selectedReport = $repo->getReportById($selectedReportId);
    if ($selectedReport !== null) {
        $view = 'report';
    }
}

$statsRange = in_array($_GET['range'] ?? '', ['3d', '7d', '30d', 'all'], true) ? (string) $_GET['range'] : 'all';
$calendarDays = $repo->getCalendarDaysGrouped();
$activeDate = $selectedReport?->reportDate ?? (array_key_first($calendarDays) ?: gmdate('Y-m-d'));

$calendarHighlights = [];
foreach ($calendarDays as $dStr => $dReps) {
    $hasFail = false;
    $hasWarn = false;
    foreach ($dReps as $dr) {
        if ($dr['security_status'] === 'CRITICAL') {
            $hasFail = true;
        } elseif ($dr['security_status'] === 'WARNING_INFO') {
            $hasWarn = true;
        }
    }
    $calendarHighlights[$dStr] = [
        'count' => count($dReps),
        'status' => $hasFail ? 'CRITICAL' : ($hasWarn ? 'WARNING_INFO' : 'SECURE'),
    ];
}

// Dashboard i Statystyki OSINT korzystają z pełnego zestawu danych analitycznych i wybranego filtra czasu
$analytics = ($view === 'dashboard' || $view === 'stats') ? $repo->getAnalyticsData($statsRange) : [];
$mailAccounts = $imapService->getAllAccounts();
$mfaRequiredAccounts = $imapService->getAccountsRequiringMfa();
$editingAccount = null;
if ($view === 'settings' && isset($_GET['edit_account'])) {
    $editingAccount = $imapService->getAccountById((int) $_GET['edit_account']);
}
$appSettings = Database::getAllSettings($pdo);
$currentPublicIp = $mailAccounts !== [] ? WebmailAuthService::getCurrentPublicIp(300) : '';

function e(string $val): string
{
    return htmlspecialchars($val, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}
?>
<!DOCTYPE html>
<html lang="pl" class="">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>DMARC Vision — Centrum Bezpieczeństwa Poczty (PHP 8.5)</title>
    <script>
        (function() {
            const savedTheme = localStorage.getItem('dmarc_theme');
            const prefersDark = window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches;
            if (savedTheme === 'dark' || (!savedTheme && prefersDark)) {
                document.documentElement.classList.add('dark');
            }
        })();
    </script>
    <script src="https://cdn.tailwindcss.com"></script>
    <script>
        tailwind.config = {
            darkMode: 'class',
        };
    </script>
    <script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.4/dist/chart.umd.min.js"></script>
    <style>
        .sidebar-scroll::-webkit-scrollbar { width: 6px; }
        .sidebar-scroll::-webkit-scrollbar-track { background: transparent; }
        .sidebar-scroll::-webkit-scrollbar-thumb { background: #cbd5e1; border-radius: 9999px; }
        .dark .sidebar-scroll::-webkit-scrollbar-thumb { background: #334155; }
        .sidebar-scroll::-webkit-scrollbar-thumb:hover { background: #94a3b8; }
    </style>
</head>
<body class="bg-slate-100 dark:bg-slate-950 text-slate-800 dark:text-slate-100 min-h-screen font-sans antialiased flex flex-col transition-colors duration-200">

<!-- Górny pasek nawigacji (pełna szerokość) -->
<header class="bg-white dark:bg-slate-900 border-b border-slate-200 dark:border-slate-800 sticky top-0 z-30 shadow-xs transition-colors">
    <div class="w-full max-w-[1920px] mx-auto px-4 sm:px-6 h-16 flex items-center justify-between gap-4">
        <div class="flex items-center gap-6">
            <a href="?view=dashboard" class="flex items-center gap-2.5 group">
                <div class="w-9 h-9 rounded-xl bg-blue-600 text-white flex items-center justify-center font-black shadow-sm group-hover:bg-blue-700 transition">
                    DV
                </div>
                <div>
                    <div class="font-extrabold text-slate-900 dark:text-white leading-none tracking-tight">DMARC Vision</div>
                    <div class="text-[11px] text-slate-500 dark:text-slate-400 font-medium mt-0.5">PHP <?= PHP_VERSION ?> • SQLite &amp; Auto-IMAP</div>
                </div>
            </a>

            <nav class="hidden md:flex items-center gap-1 bg-slate-100 dark:bg-slate-800/90 p-1 rounded-xl border border-slate-200/80 dark:border-slate-700/80">
                <a href="?view=dashboard&range=<?= e($statsRange) ?>"
                   class="px-3.5 py-1.5 rounded-lg text-sm font-semibold transition <?= $view === 'dashboard' ? 'bg-white dark:bg-slate-900 text-blue-600 dark:text-blue-400 shadow-xs' : 'text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white' ?>">
                    📊 Dashboard &amp; OSINT IP
                </a>
                <a href="?view=settings"
                   class="px-3.5 py-1.5 rounded-lg text-sm font-semibold transition <?= $view === 'settings' ? 'bg-white dark:bg-slate-900 text-blue-600 dark:text-blue-400 shadow-xs' : 'text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white' ?>">
                    ⚙️ Ustawienia (IMAP i Alerty)
                </a>
            </nav>
        </div>

        <div class="flex items-center gap-2.5">
            <?php
                $intervalMin = (int) ($appSettings['sync_interval_minutes'] ?? 5);
                $notifyOn = ($appSettings['notify_enabled'] ?? '0') === '1';
            ?>
            <a href="?view=settings" class="hidden xl:inline-flex items-center gap-2 px-3 py-1.5 rounded-xl bg-slate-100 dark:bg-slate-800 text-xs text-slate-600 dark:text-slate-300 border border-slate-200 dark:border-slate-700 hover:border-blue-400 transition" title="Konfiguracja harmonogramu i powiadomień">
                <span>⏱️ Sync: <strong><?= $intervalMin > 0 ? "co {$intervalMin} min" : 'Wyłączony' ?></strong></span>
                <span class="text-slate-300 dark:text-slate-600">|</span>
                <span>🔔 Alerty: <strong><?= $notifyOn ? 'Włączone' : 'Wyłączone' ?></strong></span>
            </a>

            <!-- Przełącznik trybu jasnego / ciemnego -->
            <button type="button" onclick="toggleDarkMode()" id="themeToggleBtn"
                    class="inline-flex items-center justify-center w-9 h-9 rounded-xl bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 text-slate-700 dark:text-amber-300 border border-slate-200 dark:border-slate-700 transition cursor-pointer"
                    title="Przełącz tryb jasny / ciemny">
                <span id="themeIconSun" class="hidden dark:inline text-base">☀️</span>
                <span id="themeIconMoon" class="inline dark:hidden text-base">🌙</span>
            </button>

            <form method="POST" onsubmit="event.preventDefault(); startImapSync('all');" class="inline">
                <input type="hidden" name="action" value="sync_all_accounts">
                <button type="submit" id="topSyncAllBtn"
                        class="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 text-slate-700 dark:text-slate-200 text-sm font-semibold border border-slate-200 dark:border-slate-700 transition cursor-pointer"
                        title="Pobierz nowe raporty ze skonfigurowanych skrzynek IMAP">
                    <span id="topSyncIcon">🔄</span>
                    <span class="hidden sm:inline">Pobierz z poczty</span>
                </button>
            </form>

            <?php if ($mailAccounts !== []): ?>
                <?php
                $topWmAcc = $mailAccounts[0];
                foreach ($mailAccounts as $candidateAcc) {
                    if ((int) ($candidateAcc['is_active'] ?? 0) === 1) {
                        $topWmAcc = $candidateAcc;
                        break;
                    }
                }
                $topWmValid = WebmailAuthService::isWebmailAuthValid($topWmAcc, $appSettings, $currentPublicIp);
                $topWmBtnClass = $topWmValid
                    ? 'bg-emerald-50 dark:bg-emerald-950/50 hover:bg-emerald-100 dark:hover:bg-emerald-900/60 text-emerald-700 dark:text-emerald-300 border-emerald-300 dark:border-emerald-700'
                    : 'bg-rose-600 hover:bg-rose-700 text-white border-rose-600 shadow-sm';
                ?>
                <button type="button"
                        id="topWebmailAuthBtn"
                        data-wm-account-btn="<?= (int) $topWmAcc['id'] ?>"
                        onclick="openWebmailAuthModal(<?= (int) $topWmAcc['id'] ?>, <?= htmlspecialchars(json_encode((string) $topWmAcc['account_name'], JSON_UNESCAPED_UNICODE), ENT_QUOTES, 'UTF-8') ?>, <?= htmlspecialchars(json_encode((string) $topWmAcc['username'], JSON_UNESCAPED_UNICODE), ENT_QUOTES, 'UTF-8') ?>, <?= htmlspecialchars(json_encode((string) $topWmAcc['password'], JSON_UNESCAPED_UNICODE), ENT_QUOTES, 'UTF-8') ?>, <?= trim((string) ($topWmAcc['totp_secret'] ?? '')) !== '' ? 'true' : 'false' ?>, <?= htmlspecialchars(json_encode((string) ($topWmAcc['webmail_url'] ?? ''), JSON_UNESCAPED_UNICODE), ENT_QUOTES, 'UTF-8') ?>)"
                        class="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl text-sm font-semibold border transition cursor-pointer <?= $topWmBtnClass ?>"
                        title="<?= $topWmValid ? 'Webmail 2FA autoryzowany (<24h dla bieżącego IP)' : 'Brak ważnej autoryzacji Webmail 2FA (minęło 24h lub zmieniło się IP) — kliknij, aby autoryzować' ?>">
                    <span>🌐</span>
                    <span class="hidden sm:inline">Webmail 2FA</span>
                </button>
            <?php endif; ?>

            <button type="button" onclick="document.getElementById('uploadModal').classList.remove('hidden')"
                    class="inline-flex items-center gap-2 px-4 py-2 rounded-xl bg-blue-600 hover:bg-blue-700 text-white text-sm font-semibold shadow-sm transition cursor-pointer">
                <svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                    <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M4 16v1a3 3 0 003 3h10a3 3 0 003-3v-1m-4-8l-4-4m0 0L8 8m4-4v12"/>
                </svg>
                Wgraj raporty
            </button>
        </div>
    </div>
</header>

<!-- Główny układ: Szeroka przestrzeń robocza (1920px max) + kompaktowy lewy pasek kalendarza -->
<div class="w-full max-w-[1920px] mx-auto flex-1 flex flex-col lg:flex-row gap-5 px-4 sm:px-6 py-5">

    <!-- LEWY PANEL: Interaktywny Kalendarz + Lista dni -->
    <aside class="w-full lg:w-72 xl:w-80 shrink-0 flex flex-col gap-4">
        <div class="bg-white dark:bg-slate-900 rounded-2xl border border-slate-200/90 dark:border-slate-800 p-4 shadow-xs transition-colors">
            <div class="flex items-center justify-between text-xs font-bold uppercase tracking-wider text-slate-500 dark:text-slate-400 mb-3">
                <div class="flex items-center gap-2">
                    <svg class="w-4 h-4 text-blue-600 dark:text-blue-400" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                        <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M8 7V3m8 4V3m-9 8h10M5 21h14a2 2 0 002-2V7a2 2 0 00-2-2H5a2 2 0 00-2 2v12a2 2 0 002 2z"/>
                    </svg>
                    Przejdź do daty raportu
                </div>
            </div>

            <div class="relative">
                <div class="flex items-center gap-2">
                    <button type="button" id="calendarTriggerBtn" onclick="toggleVisualCalendar()"
                            class="flex-1 flex items-center justify-between px-3 py-2 text-sm font-semibold text-slate-800 dark:text-slate-100 bg-white dark:bg-slate-800 border border-slate-300 dark:border-slate-700 hover:border-blue-500 dark:hover:border-blue-400 rounded-xl focus:outline-none focus:ring-2 focus:ring-blue-500 transition cursor-pointer">
                        <span id="selectedDateLabel"><?= e($activeDate) ?></span>
                        <svg class="w-4 h-4 text-slate-500 dark:text-slate-400" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                            <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M8 7V3m8 4V3m-9 8h10M5 21h14a2 2 0 002-2V7a2 2 0 00-2-2H5a2 2 0 00-2 2v12a2 2 0 002 2z"/>
                        </svg>
                    </button>

                    <button type="button" onclick="toggleVisualCalendar()"
                            class="p-2.5 rounded-xl bg-blue-600 hover:bg-blue-700 text-white transition cursor-pointer" title="Otwórz kalendarz raportów">
                        <svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                            <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M21 21l-6-6m2-5a7 7 0 11-14 0 7 7 0 0114 0z"/>
                        </svg>
                    </button>
                </div>

                <!-- INTERAKTYWNY POPUP KALENDARZA Z PODŚWIETLANIEM DNI -->
                <div id="visualCalendarPopover"
                     class="hidden mt-2 p-3.5 rounded-2xl bg-white dark:bg-slate-800 border border-slate-200 dark:border-slate-700 shadow-xl z-40">
                    <div class="flex items-center justify-between mb-3">
                        <button type="button" onclick="changeCalMonth(-1)"
                                class="p-1.5 rounded-lg hover:bg-slate-100 dark:hover:bg-slate-700 text-slate-600 dark:text-slate-300 cursor-pointer" title="Poprzedni miesiąc">
                            ◀
                        </button>
                        <div id="calMonthYearTitle" class="text-sm font-extrabold text-slate-900 dark:text-white capitalize"></div>
                        <button type="button" onclick="changeCalMonth(1)"
                                class="p-1.5 rounded-lg hover:bg-slate-100 dark:hover:bg-slate-700 text-slate-600 dark:text-slate-300 cursor-pointer" title="Następny miesiąc">
                            ▶
                        </button>
                    </div>

                    <div class="grid grid-cols-7 gap-1 text-center text-[11px] font-bold text-slate-400 dark:text-slate-500 mb-1.5">
                        <div>Pn</div><div>Wt</div><div>Śr</div><div>Cz</div><div>Pt</div><div>So</div><div>Nd</div>
                    </div>

                    <div id="calDaysGrid" class="grid grid-cols-7 gap-1 text-center text-xs"></div>

                    <div class="mt-3 pt-2.5 border-t border-slate-100 dark:border-slate-700 flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-500 dark:text-slate-400">
                        <div class="flex items-center gap-1.5">
                            <span class="w-2.5 h-2.5 rounded-full bg-blue-600 inline-block"></span>
                            <span>Raporty OK</span>
                        </div>
                        <div class="flex items-center gap-1.5">
                            <span class="w-2.5 h-2.5 rounded-full bg-rose-500 inline-block"></span>
                            <span>Wykryto błędy</span>
                        </div>
                    </div>
                </div>
            </div>

            <div class="flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400 mt-3">
                <span class="w-2.5 h-2.5 rounded-full border-2 border-blue-600 bg-blue-50 dark:bg-blue-950 inline-block"></span>
                <span>Kliknij datę — podświetlone dni zawierają raporty</span>
            </div>

            <div id="dateJumpFeedback" class="hidden mt-3 px-3 py-2 rounded-xl text-xs font-medium"></div>
        </div>

        <!-- Lista dni z raportami -->
        <div class="space-y-2.5 max-h-[calc(100vh-280px)] overflow-y-auto pr-1 sidebar-scroll" id="calendarDaysList">
            <?php if ($calendarDays === []): ?>
                <div class="bg-white dark:bg-slate-900 rounded-2xl border border-dashed border-slate-300 dark:border-slate-700 p-6 text-center text-sm text-slate-500 dark:text-slate-400">
                    Brak zapisanych raportów w bazie SQLite.<br>
                    Wgraj pliki ręcznie lub dodaj skrzynkę IMAP w <strong>Ustawieniach</strong>.
                </div>
            <?php else: ?>
                <?php foreach ($calendarDays as $date => $dayReports): ?>
                    <?php
                        $isExpanded = ($date === $activeDate);
                        $dayHasError = false;
                        foreach ($dayReports as $dr) {
                            if ((int) $dr['failed_messages'] > 0) {
                                $dayHasError = true;
                                break;
                            }
                        }
                    ?>
                    <div class="bg-white dark:bg-slate-900 rounded-2xl border transition <?= $isExpanded ? 'border-blue-400 dark:border-blue-500 ring-2 ring-blue-500/15' : 'border-slate-200 dark:border-slate-800 hover:border-slate-300 dark:hover:border-slate-700' ?>"
                         data-calendar-date="<?= e($date) ?>">
                        <div class="flex items-center justify-between px-4 py-3 cursor-pointer select-none"
                             onclick="toggleDayAccordion('<?= e($date) ?>')">
                            <div class="flex items-center gap-2">
                                <svg class="w-4 h-4 <?= $isExpanded ? 'text-blue-600 dark:text-blue-400' : 'text-blue-500' ?>" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                    <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M8 7V3m8 4V3m-9 8h10M5 21h14a2 2 0 002-2V7a2 2 0 00-2-2H5a2 2 0 00-2 2v12a2 2 0 002 2z"/>
                                </svg>
                                <span class="font-bold text-sm <?= $isExpanded ? 'text-blue-600 dark:text-blue-400' : 'text-slate-800 dark:text-slate-100' ?>">
                                    <?= e($date) ?>
                                </span>
                                <span class="text-[11px] font-semibold px-2 py-0.5 rounded-full <?= $dayHasError ? 'bg-rose-100 dark:bg-rose-950 text-rose-700 dark:text-rose-300' : 'bg-blue-50 dark:bg-blue-950 text-blue-600 dark:text-blue-300' ?>">
                                    <?= count($dayReports) ?>
                                </span>
                            </div>

                            <div class="flex items-center gap-1.5">
                                <form method="POST" onsubmit="event.stopPropagation(); return confirm('Usunąć wszystkie raporty z dnia <?= e($date) ?>?');" class="inline">
                                    <input type="hidden" name="action" value="delete_day">
                                    <input type="hidden" name="date" value="<?= e($date) ?>">
                                    <button type="submit" onclick="event.stopPropagation();" class="p-1 text-slate-400 hover:text-rose-600 dark:hover:text-rose-400 transition cursor-pointer" title="Usuń dzień">
                                        <svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                            <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M19 7l-.867 12.142A2 2 0 0116.138 21H7.862a2 2 0 01-1.995-1.858L5 7m5 4v6m4-6v6m1-10V4a1 1 0 00-1-1h-4a1 1 0 00-1 1v3M4 7h16"/>
                                        </svg>
                                    </button>
                                </form>
                                <svg id="chevron-<?= e($date) ?>" class="w-4 h-4 text-slate-400 transition-transform <?= $isExpanded ? 'rotate-90 text-blue-600 dark:text-blue-400' : '' ?>" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                    <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M9 5l7 7-7 7"/>
                                </svg>
                            </div>
                        </div>

                        <div id="day-list-<?= e($date) ?>" class="<?= $isExpanded ? '' : 'hidden' ?> border-t border-slate-100 dark:border-slate-800 px-3 py-2 space-y-1.5 bg-slate-50/70 dark:bg-slate-950/50 rounded-b-2xl">
                            <?php foreach ($dayReports as $rep): ?>
                                <?php
                                    $isSelected = ($selectedReportId === (int) $rep['id']);
                                    $statusDot = match ($rep['security_status']) {
                                        'CRITICAL' => 'bg-rose-500',
                                        'WARNING_INFO' => 'bg-amber-400',
                                        default => 'bg-emerald-500',
                                    };
                                ?>
                                <a href="?view=report&report_id=<?= (int) $rep['id'] ?>"
                                   class="block p-2.5 rounded-xl border text-xs transition <?= $isSelected ? 'bg-blue-600 text-white border-blue-600 shadow-xs' : 'bg-white dark:bg-slate-900 hover:bg-blue-50/60 dark:hover:bg-slate-800 text-slate-700 dark:text-slate-200 border-slate-200/80 dark:border-slate-800' ?>">
                                    <div class="flex items-center justify-between gap-2">
                                        <div class="flex items-center gap-2 font-bold truncate">
                                            <span class="w-2 h-2 rounded-full shrink-0 <?= $isSelected ? 'bg-white' : $statusDot ?>"></span>
                                            <span class="truncate"><?= e((string) $rep['org_name']) ?></span>
                                        </div>
                                        <span class="shrink-0 font-semibold px-1.5 py-0.5 rounded <?= $isSelected ? 'bg-blue-500 text-white' : 'bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-300' ?>">
                                            <?= (int) $rep['total_messages'] ?> szt.
                                        </span>
                                    </div>
                                    <div class="mt-1 flex items-center justify-between text-[11px] <?= $isSelected ? 'text-blue-100' : 'text-slate-500 dark:text-slate-400' ?>">
                                        <span class="truncate"><?= e((string) $rep['domain']) ?></span>
                                        <span>PASS: <?= (int) $rep['passed_messages'] ?> / FAIL: <?= (int) $rep['failed_messages'] ?></span>
                                    </div>
                                </a>
                            <?php endforeach; ?>
                        </div>
                    </div>
                <?php endforeach; ?>
            <?php endif; ?>
        </div>
    </aside>

    <!-- PRAWA PRZESTRZEŃ ROBOCZA -->
    <main class="flex-1 min-w-0">

        <!-- PASEK POSTĘPU POBIERANIA WIADOMOŚCI IMAP (LIVE) -->
        <div id="imapProgressPanel" class="hidden mb-5 p-5 rounded-2xl bg-white dark:bg-slate-900 border-2 border-blue-500/70 dark:border-blue-500/60 shadow-lg transition-all">
            <div class="flex flex-col sm:flex-row sm:items-center justify-between gap-2 mb-3">
                <div class="flex items-center gap-2.5">
                    <span id="imapProgressSpinner" class="inline-block w-5 h-5 border-2 border-blue-600 border-t-transparent rounded-full animate-spin shrink-0"></span>
                    <h3 id="imapProgressTitle" class="text-sm sm:text-base font-extrabold text-slate-900 dark:text-white">
                        Pobieranie raportów ze skrzynki IMAP...
                    </h3>
                </div>
                <div class="flex items-center gap-2">
                    <span id="imapProgressPercent" class="px-2.5 py-0.5 rounded-full text-xs font-extrabold bg-blue-100 dark:bg-blue-950 text-blue-700 dark:text-blue-300">
                        0%
                    </span>
                    <button type="button" id="imapProgressCloseBtn" onclick="closeImapProgress()" class="hidden px-2.5 py-1 rounded-lg text-xs font-bold bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 text-slate-600 dark:text-slate-300 cursor-pointer">
                        Zamknij ✕
                    </button>
                </div>
            </div>

            <!-- Pasek wizualny -->
            <div class="w-full h-3.5 bg-slate-200 dark:bg-slate-800 rounded-full overflow-hidden mb-3 p-0.5">
                <div id="imapProgressBar"
                     class="h-full bg-gradient-to-r from-blue-600 via-indigo-500 to-emerald-500 rounded-full transition-all duration-300 ease-out"
                     style="width: 6%;"></div>
            </div>

            <div class="flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs">
                <div id="imapProgressStatusText" class="text-slate-600 dark:text-slate-300 font-medium">
                    Nawiązywanie połączenia z serwerem pocztowym...
                </div>
                <div class="flex flex-wrap items-center gap-3 font-semibold text-slate-700 dark:text-slate-200 shrink-0">
                    <span>📬 Wiadomości: <strong id="imapStatScanned">0 / 0</strong></span>
                    <span class="text-emerald-600 dark:text-emerald-400">✅ Nowe: <strong id="imapStatImported">0</strong></span>
                    <span class="text-slate-500 dark:text-slate-400">♻️ Duplikaty: <strong id="imapStatDuplicates">0</strong></span>
                </div>
            </div>

            <div id="imapProgressErrors" class="hidden mt-3 p-3 rounded-xl bg-rose-50 dark:bg-rose-950/60 border border-rose-200 dark:border-rose-800 text-rose-800 dark:text-rose-200 text-xs"></div>
        </div>


        <?php if ($flashSuccess !== null): ?>
            <div class="mb-5 p-4 rounded-2xl bg-emerald-50 dark:bg-emerald-950/60 border border-emerald-200 dark:border-emerald-800 text-emerald-800 dark:text-emerald-200 text-sm font-medium">
                ✅ <?= e($flashSuccess) ?>
            </div>
        <?php endif; ?>

        <?php if ($flashErrors !== []): ?>
            <div class="mb-5 p-4 rounded-2xl bg-rose-50 dark:bg-rose-950/60 border border-rose-200 dark:border-rose-800 text-rose-800 dark:text-rose-200 text-sm space-y-1">
                <strong>Komunikaty błędów:</strong>
                <ul class="list-disc list-inside text-xs">
                    <?php foreach ($flashErrors as $err): ?>
                        <li><?= e($err) ?></li>
                    <?php endforeach; ?>
                </ul>
            </div>
        <?php endif; ?>

        <?php if ($mfaRequiredAccounts !== []): ?>
            <!-- BANER MFA / 2FA: WYMAGANE ODŚWIEŻENIE KODU RAZ NA DOBĘ -->
            <div class="mb-5 p-5 rounded-2xl bg-amber-50 dark:bg-amber-950/60 border-2 border-amber-400 dark:border-amber-600 shadow-sm">
                <div class="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
                    <div>
                        <div class="flex items-center gap-2 text-amber-900 dark:text-amber-200 font-extrabold text-base">
                            <span>🔐 Wymagany kod MFA (2FA) do wznowienia pobierania poczty IMAP</span>
                        </div>
                        <p class="text-xs text-amber-800 dark:text-amber-300 mt-1">
                            Sesja 24-godzinna dla poniższej skrzynki pocztowej wygasła lub wymaga autoryzacji dwuskładnikowej. Wpisz aktualny <strong>6-cyfrowy kod MFA</strong> z aplikacji Authenticator / SMS, aby odświeżyć dostęp na kolejne 24h.
                        </p>
                    </div>
                </div>

                <div class="mt-4 space-y-3">
                    <?php foreach ($mfaRequiredAccounts as $mfaAcc): ?>
                        <form method="POST" class="flex flex-col sm:flex-row sm:items-center justify-between gap-3 p-3.5 rounded-xl bg-white dark:bg-slate-900 border border-amber-300 dark:border-amber-700/80">
                            <input type="hidden" name="action" value="submit_mfa_code">
                            <input type="hidden" name="account_id" value="<?= (int) $mfaAcc['id'] ?>">
                            <input type="hidden" name="sync_immediately" value="1">

                            <div class="text-xs">
                                <div class="font-extrabold text-slate-900 dark:text-white text-sm">
                                    <?= e((string) $mfaAcc['account_name']) ?>
                                    <span class="text-slate-400 font-normal">(<?= e((string) $mfaAcc['username']) ?>)</span>
                                </div>
                                <div class="text-slate-500 dark:text-slate-400 mt-0.5">
                                    Serwer: <code><?= e((string) $mfaAcc['imap_host']) ?></code> • Ostatni status: <span class="text-rose-600 dark:text-rose-400 font-semibold"><?= e((string) ($mfaAcc['last_sync_status'] ?? 'Oczekuje na kod MFA')) ?></span>
                                </div>
                            </div>

                            <div class="flex flex-wrap items-center gap-2">
                                <input type="text" name="mfa_code" inputmode="numeric" pattern="[0-9A-Za-z]{4,12}" maxlength="12"
                                       placeholder="Wpisz 6-cyfrowy kod MFA" required
                                       class="w-48 px-3.5 py-2 text-sm font-mono font-bold tracking-widest text-center bg-slate-50 dark:bg-slate-800 border-2 border-amber-400 dark:border-amber-500 text-slate-900 dark:text-white rounded-xl focus:ring-2 focus:ring-amber-500 focus:outline-none">
                                <button type="submit"
                                        class="px-4 py-2 rounded-xl bg-amber-600 hover:bg-amber-700 text-white text-xs font-extrabold shadow-xs transition cursor-pointer">
                                    🔓 Odśwież sesję i pobierz raporty
                                </button>
                            </div>
                        </form>
                    <?php endforeach; ?>
                </div>
            </div>
        <?php endif; ?>

        <!-- Przełącznik mobilny widoków -->
        <div class="flex md:hidden items-center gap-2 mb-4">
            <a href="?view=dashboard&range=<?= e($statsRange) ?>" class="flex-1 text-center py-2 rounded-xl text-xs font-bold <?= $view === 'dashboard' ? 'bg-blue-600 text-white' : 'bg-white dark:bg-slate-900 text-slate-700 dark:text-slate-200 border border-slate-200 dark:border-slate-800' ?>">📊 Dashboard &amp; OSINT</a>
            <a href="?view=settings" class="flex-1 text-center py-2 rounded-xl text-xs font-bold <?= $view === 'settings' ? 'bg-blue-600 text-white' : 'bg-white dark:bg-slate-900 text-slate-700 dark:text-slate-200 border border-slate-200 dark:border-slate-800' ?>">⚙️ Ustawienia</a>
        </div>

        <?php if ($view === 'settings'): ?>
            <!-- ===================================================================== -->
            <!-- WIDOK: USTAWIENIA (HARMONOGRAM, IMAP ORAZ MODUŁ POWIADOMIEŃ E-MAIL)   -->
            <!-- ===================================================================== -->
            <div class="space-y-6">
                <div class="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
                    <div>
                        <h1 class="text-2xl font-extrabold text-slate-900 dark:text-white">⚙️ Ustawienia — Harmonogram, Poczta IMAP i Powiadomienia</h1>
                        <p class="text-sm text-slate-500 dark:text-slate-400 mt-0.5">
                            Skonfiguruj częstotliwość automatycznego pobierania raportów, skrzynki odbiorcze IMAP oraz alerty mailowe o wykrytych problemach.
                        </p>
                    </div>

                    <form method="POST" onsubmit="event.preventDefault(); startImapSync('all');">
                        <input type="hidden" name="action" value="sync_all_accounts">
                        <button type="submit"
                                class="px-4 py-2.5 rounded-xl bg-emerald-600 hover:bg-emerald-700 text-white text-sm font-bold shadow-sm transition cursor-pointer">
                            🔄 Synchronizuj wszystkie konta teraz
                        </button>
                    </form>
                </div>

                <!-- SEKCJA 1: HARMONOGRAM AUTOMATYCZNEGO POBIERANIA POCZTY -->
                <div class="bg-white dark:bg-slate-900 rounded-2xl border border-slate-200 dark:border-slate-800 p-6 shadow-xs">
                    <div class="flex flex-col lg:flex-row lg:items-center justify-between gap-6">
                        <div>
                            <h2 class="text-base font-extrabold text-slate-900 dark:text-white flex items-center gap-2">
                                <span>⏱️ Harmonogram automatycznego pobierania poczty (Auto-Sync)</span>
                            </h2>
                            <p class="text-xs text-slate-500 dark:text-slate-400 mt-1">
                                Określ, co ile minut aplikacja ma automatycznie sprawdzać wszystkie aktywne skrzynki IMAP i pobierać nowe raporty DMARC w tle.
                                <?php
                                    $lastAutoTs = (int) ($appSettings['last_auto_sync_ts'] ?? 0);
                                    $lastAutoLabel = $lastAutoTs > 0 ? gmdate('Y-m-d H:i:s', $lastAutoTs) . ' UTC' : 'Oczekuje na uruchomienie';
                                ?>
                                <br>Ostatnie automatyczne sprawdzenie: <strong class="text-slate-700 dark:text-slate-200"><?= e($lastAutoLabel) ?></strong>
                            </p>
                        </div>

                        <form method="POST" class="flex flex-wrap items-center gap-3">
                            <input type="hidden" name="action" value="save_schedule">
                            <label class="text-xs font-bold text-slate-700 dark:text-slate-300">Pobieraj pocztę co:</label>
                            <select name="sync_interval_minutes"
                                    class="px-3.5 py-2 text-sm font-semibold bg-white dark:bg-slate-800 border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-white rounded-xl focus:ring-2 focus:ring-blue-500 focus:outline-none">
                                <?php
                                    $currentInterval = (int) ($appSettings['sync_interval_minutes'] ?? 10);
                                    if ($currentInterval > 0 && $currentInterval < 10) {
                                        $currentInterval = 10;
                                    }
                                    $intervals = [
                                        10 => 'Co 10 minut (domyślnie)',
                                        15 => 'Co 15 minut',
                                        30 => 'Co 30 minut',
                                        60 => 'Co 1 godzinę',
                                        180 => 'Co 3 godziny',
                                        360 => 'Co 6 godzin',
                                        0 => 'Wyłączone (tylko ręcznie)',
                                    ];
                                ?>
                                <?php foreach ($intervals as $mins => $label): ?>
                                    <option value="<?= $mins ?>" <?= $currentInterval === $mins ? 'selected' : '' ?>><?= e($label) ?></option>
                                <?php endforeach; ?>
                            </select>

                            <button type="submit"
                                    class="px-4 py-2 rounded-xl bg-blue-600 hover:bg-blue-700 text-white text-sm font-bold shadow-sm transition cursor-pointer">
                                Zapisz harmonogram
                            </button>
                        </form>
                    </div>
                </div>

                <!-- SEKCJA 2: MODUŁ POWIADOMIEŃ E-MAIL O PROBLEMACH W RAPORTACH -->
                <div id="notifications-section" class="bg-white dark:bg-slate-900 rounded-2xl border border-slate-200 dark:border-slate-800 p-6 shadow-xs">
                    <div class="flex flex-wrap items-start justify-between gap-3 mb-4">
                        <div>
                            <div class="flex flex-wrap items-center gap-2.5">
                                <h2 class="text-base font-extrabold text-slate-900 dark:text-white flex items-center gap-2">
                                    <span>🔔 Moduł powiadomień e-mail o wykrytych problemach DMARC</span>
                                </h2>
                                <?php if (($appSettings['smtp_host'] ?? '') !== '' || ($appSettings['notify_recipient'] ?? '') !== ''): ?>
                                    <span class="px-2.5 py-0.5 rounded-full text-[11px] font-bold <?= ($appSettings['notify_enabled'] ?? '0') === '1' ? 'bg-emerald-100 dark:bg-emerald-950 text-emerald-800 dark:text-emerald-300' : 'bg-amber-100 dark:bg-amber-950 text-amber-800 dark:text-amber-300' ?>">
                                        <?= ($appSettings['notify_enabled'] ?? '0') === '1' ? '● Konto skonfigurowane (Aktywne)' : '○ Konto skonfigurowane (Wyłączone)' ?>
                                    </span>
                                <?php else: ?>
                                    <span class="px-2.5 py-0.5 rounded-full text-[11px] font-bold bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-400">
                                        Brak skonfigurowanego konta SMTP
                                    </span>
                                <?php endif; ?>
                            </div>
                            <p class="text-xs text-slate-500 dark:text-slate-400 mt-1">
                                Edytuj poniżej dane odbiorcy, serwera SMTP oraz hasło konta wysyłającego alerty (pozostaw hasło puste, aby zachować obecne).
                            </p>
                        </div>

                        <?php if (($appSettings['smtp_host'] ?? '') !== '' || ($appSettings['notify_recipient'] ?? '') !== ''): ?>
                            <form method="POST" onsubmit="return confirm('Wyczyścić zapisane dane konta SMTP i odbiorcy powiadomień?');" class="inline">
                                <input type="hidden" name="action" value="clear_notifications">
                                <button type="submit"
                                        class="px-3 py-1.5 rounded-xl bg-white dark:bg-slate-800 hover:bg-rose-50 dark:hover:bg-rose-950/60 text-rose-600 dark:text-rose-400 border border-slate-300 dark:border-slate-600 text-xs font-bold transition cursor-pointer">
                                    🗑️ Wyczyść dane konta SMTP
                                </button>
                            </form>
                        <?php endif; ?>
                    </div>

                    <form method="POST" class="space-y-5">
                        <input type="hidden" name="action" value="save_notifications">

                        <div class="grid grid-cols-1 lg:grid-cols-3 gap-5">
                            <!-- Kolumna 1: Odbiorca i warunki alertu -->
                            <div class="space-y-4 p-4 rounded-2xl bg-slate-50 dark:bg-slate-800/50 border border-slate-200/80 dark:border-slate-700/80">
                                <label class="flex items-center gap-2.5 text-sm font-bold text-slate-900 dark:text-white cursor-pointer">
                                    <input type="checkbox" name="notify_enabled" <?= ($appSettings['notify_enabled'] ?? '0') === '1' ? 'checked' : '' ?> class="w-4 h-4 rounded text-blue-600">
                                    <span>Włącz powiadomienia e-mail</span>
                                </label>

                                <div>
                                    <label class="block text-xs font-bold text-slate-700 dark:text-slate-300 mb-1">Adres e-mail odbiorcy alertów</label>
                                    <input type="email" name="notify_recipient" value="<?= e($appSettings['notify_recipient'] ?? '') ?>"
                                           placeholder="admin@twojadomena.pl"
                                           class="w-full px-3 py-2 text-sm bg-white dark:bg-slate-800 border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-white rounded-xl focus:ring-2 focus:ring-blue-500 focus:outline-none">
                                </div>

                                <div class="space-y-2 pt-1">
                                    <div class="text-xs font-bold text-slate-500 dark:text-slate-400 uppercase">Kiedy wysyłać powiadomienie:</div>
                                    <label class="flex items-center gap-2 text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
                                        <input type="checkbox" name="notify_on_critical" <?= ($appSettings['notify_on_critical'] ?? '1') === '1' ? 'checked' : '' ?> class="rounded text-rose-600">
                                        <span>🚨 Błędy krytyczne (Nieautoryzowane źródło / SPF+DKIM FAIL)</span>
                                    </label>
                                    <label class="flex items-center gap-2 text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
                                        <input type="checkbox" name="notify_on_warning" <?= ($appSettings['notify_on_warning'] ?? '0') === '1' ? 'checked' : '' ?> class="rounded text-amber-500">
                                        <span>🟡 Ostrzeżenia informacyjne (ARC Fail przy zaliczonym SPF/DKIM)</span>
                                    </label>
                                </div>
                            </div>

                            <!-- Kolumna 2: Serwer wysyłkowy SMTP -->
                            <div class="space-y-3 p-4 rounded-2xl bg-slate-50 dark:bg-slate-800/50 border border-slate-200/80 dark:border-slate-700/80">
                                <div class="text-xs font-bold text-slate-500 dark:text-slate-400 uppercase">Serwer wysyłkowy SMTP</div>

                                <div class="grid grid-cols-3 gap-2">
                                    <div class="col-span-2">
                                        <label class="block text-xs font-bold text-slate-700 dark:text-slate-300 mb-1">Host SMTP</label>
                                        <input type="text" name="smtp_host" value="<?= e($appSettings['smtp_host'] ?? '') ?>"
                                               placeholder="np. smtp.twojadomena.pl"
                                               class="w-full px-3 py-2 text-sm bg-white dark:bg-slate-800 border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-white rounded-xl focus:ring-2 focus:ring-blue-500 focus:outline-none">
                                    </div>
                                    <div>
                                        <label class="block text-xs font-bold text-slate-700 dark:text-slate-300 mb-1">Port</label>
                                        <input type="number" name="smtp_port" value="<?= e($appSettings['smtp_port'] ?? '465') ?>"
                                               class="w-full px-3 py-2 text-sm bg-white dark:bg-slate-800 border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-white rounded-xl focus:ring-2 focus:ring-blue-500 focus:outline-none">
                                    </div>
                                </div>

                                <div>
                                    <label class="block text-xs font-bold text-slate-700 dark:text-slate-300 mb-1">Szyfrowanie SMTP</label>
                                    <?php $smtpEnc = $appSettings['smtp_encryption'] ?? 'ssl'; ?>
                                    <select name="smtp_encryption" class="w-full px-3 py-2 text-sm bg-white dark:bg-slate-800 border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-white rounded-xl focus:ring-2 focus:ring-blue-500 focus:outline-none">
                                        <option value="ssl" <?= $smtpEnc === 'ssl' ? 'selected' : '' ?>>SSL / TLS (Port 465)</option>
                                        <option value="tls" <?= $smtpEnc === 'tls' ? 'selected' : '' ?>>STARTTLS (Port 587)</option>
                                        <option value="none" <?= $smtpEnc === 'none' ? 'selected' : '' ?>>Brak szyfrowania (Port 25)</option>
                                    </select>
                                </div>

                                <div class="grid grid-cols-2 gap-2">
                                    <div>
                                        <label class="block text-xs font-bold text-slate-700 dark:text-slate-300 mb-1">Adres nadawcy (From)</label>
                                        <input type="email" name="smtp_from_email" value="<?= e($appSettings['smtp_from_email'] ?? '') ?>"
                                               placeholder="alerty@twojadomena.pl"
                                               class="w-full px-3 py-2 text-sm bg-white dark:bg-slate-800 border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-white rounded-xl focus:ring-2 focus:ring-blue-500 focus:outline-none">
                                    </div>
                                    <div>
                                        <label class="block text-xs font-bold text-slate-700 dark:text-slate-300 mb-1">Nazwa nadawcy</label>
                                        <input type="text" name="smtp_from_name" value="<?= e($appSettings['smtp_from_name'] ?? 'DMARC Vision Alert') ?>"
                                               class="w-full px-3 py-2 text-sm bg-white dark:bg-slate-800 border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-white rounded-xl focus:ring-2 focus:ring-blue-500 focus:outline-none">
                                    </div>
                                </div>
                            </div>

                            <!-- Kolumna 3: Autoryzacja SMTP -->
                            <div class="space-y-3 p-4 rounded-2xl bg-slate-50 dark:bg-slate-800/50 border border-slate-200/80 dark:border-slate-700/80 flex flex-col justify-between">
                                <div class="space-y-3">
                                    <div class="text-xs font-bold text-slate-500 dark:text-slate-400 uppercase">Autoryzacja konta SMTP</div>

                                    <div>
                                        <label class="block text-xs font-bold text-slate-700 dark:text-slate-300 mb-1">Login SMTP</label>
                                        <input type="text" name="smtp_username" value="<?= e($appSettings['smtp_username'] ?? '') ?>"
                                               placeholder="alerty@twojadomena.pl"
                                               class="w-full px-3 py-2 text-sm bg-white dark:bg-slate-800 border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-white rounded-xl focus:ring-2 focus:ring-blue-500 focus:outline-none">
                                    </div>

                                    <div>
                                        <label class="block text-xs font-bold text-slate-700 dark:text-slate-300 mb-1">
                                            Hasło SMTP <?= ($appSettings['smtp_password'] ?? '') !== '' ? '<span class="text-emerald-600 font-normal">(zapisane — zostaw puste, aby nie zmieniać)</span>' : '' ?>
                                        </label>
                                        <input type="password" name="smtp_password" placeholder="••••••••••••"
                                               class="w-full px-3 py-2 text-sm bg-white dark:bg-slate-800 border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-white rounded-xl focus:ring-2 focus:ring-blue-500 focus:outline-none">
                                    </div>
                                </div>

                                <div class="flex flex-wrap items-center gap-2 pt-3">
                                    <button type="submit"
                                            class="flex-1 py-2.5 px-4 rounded-xl bg-blue-600 hover:bg-blue-700 text-white text-xs font-bold shadow-sm transition cursor-pointer">
                                        💾 Zapisz ustawienia alertów
                                    </button>
                                    <button type="submit" name="test_notification" value="1"
                                            class="py-2.5 px-3.5 rounded-xl bg-slate-200 dark:bg-slate-700 hover:bg-slate-300 dark:hover:bg-slate-600 text-slate-800 dark:text-white text-xs font-bold transition cursor-pointer">
                                        ✉️ Wyślij test
                                    </button>
                                </div>
                            </div>
                        </div>
                    </form>
                </div>

                <!-- SEKCJA 3: SKRZYNKI POCZTOWE IMAP (ŹRÓDŁA RAPORTÓW) -->
                <div id="imap-accounts-section" class="grid grid-cols-1 xl:grid-cols-3 gap-6">
                    <div class="bg-white dark:bg-slate-900 rounded-2xl border <?= $editingAccount !== null ? 'border-amber-400 dark:border-amber-500 ring-2 ring-amber-500/20' : 'border-slate-200 dark:border-slate-800' ?> p-6 shadow-xs">
                        <div class="flex items-center justify-between gap-2 mb-4">
                            <h2 class="text-base font-extrabold text-slate-900 dark:text-white">
                                <?= $editingAccount !== null ? '✏️ Edytuj skrzynkę IMAP' : 'Dodaj skrzynkę odbiorczą IMAP' ?>
                            </h2>
                            <?php if ($editingAccount !== null): ?>
                                <a href="?view=settings#imap-accounts-section"
                                   class="px-2.5 py-1 rounded-lg bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 text-slate-700 dark:text-slate-300 text-xs font-bold transition">
                                    ✕ Anuluj edycję
                                </a>
                            <?php endif; ?>
                        </div>

                        <?php
                            $formAccName = $editingAccount !== null ? (string) $editingAccount['account_name'] : '';
                            $formImapHost = $editingAccount !== null ? (string) $editingAccount['imap_host'] : '';
                            $formImapPort = $editingAccount !== null ? (int) $editingAccount['imap_port'] : 993;
                            $formImapEnc = $editingAccount !== null ? (string) $editingAccount['imap_encryption'] : 'ssl';
                            $formFolder = $editingAccount !== null ? (string) $editingAccount['folder'] : 'INBOX';
                            $formUsername = $editingAccount !== null ? (string) $editingAccount['username'] : '';
                            $formWebmailUrl = $editingAccount !== null ? (string) ($editingAccount['webmail_url'] ?? '') : '';
                            $formOnlyUnseen = $editingAccount !== null ? (((int) $editingAccount['only_unseen']) === 1) : false;
                            $formMarkSeen = $editingAccount !== null ? (((int) $editingAccount['mark_seen']) === 1) : true;
                            $formMfaMode = $editingAccount !== null ? (string) ($editingAccount['mfa_mode'] ?? 'none') : 'none';
                            $formMfaFormat = $editingAccount !== null ? (string) ($editingAccount['mfa_format'] ?? 'plus') : 'plus';
                            $hasSavedTotp = $editingAccount !== null && trim((string) ($editingAccount['totp_secret'] ?? '')) !== '';
                        ?>

                        <form method="POST" action="?view=settings#imap-accounts-section" class="space-y-4">
                            <?php if ($editingAccount !== null): ?>
                                <input type="hidden" name="action" value="edit_mail_account">
                                <input type="hidden" name="account_id" value="<?= (int) $editingAccount['id'] ?>">
                            <?php else: ?>
                                <input type="hidden" name="action" value="add_mail_account">
                            <?php endif; ?>

                            <div>
                                <label class="block text-xs font-bold text-slate-700 dark:text-slate-300 mb-1">Nazwa opisowa konta</label>
                                <input type="text" name="account_name" value="<?= e($formAccName) ?>" placeholder="np. Raporty DMARC - cyber_Folks" required
                                       class="w-full px-3 py-2 text-sm bg-white dark:bg-slate-800 border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-white rounded-xl focus:ring-2 focus:ring-blue-500 focus:outline-none">
                            </div>

                            <div class="grid grid-cols-3 gap-2">
                                <div class="col-span-2">
                                    <label class="block text-xs font-bold text-slate-700 dark:text-slate-300 mb-1">Serwer IMAP</label>
                                    <input type="text" name="imap_host" value="<?= e($formImapHost) ?>" placeholder="np. poczta.twojadomena.pl" required
                                           class="w-full px-3 py-2 text-sm bg-white dark:bg-slate-800 border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-white rounded-xl focus:ring-2 focus:ring-blue-500 focus:outline-none">
                                </div>
                                <div>
                                    <label class="block text-xs font-bold text-slate-700 dark:text-slate-300 mb-1">Port</label>
                                    <input type="number" name="imap_port" value="<?= $formImapPort ?>" required
                                           class="w-full px-3 py-2 text-sm bg-white dark:bg-slate-800 border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-white rounded-xl focus:ring-2 focus:ring-blue-500 focus:outline-none">
                                </div>
                            </div>

                            <div class="grid grid-cols-2 gap-2">
                                <div>
                                    <label class="block text-xs font-bold text-slate-700 dark:text-slate-300 mb-1">Szyfrowanie</label>
                                    <select name="imap_encryption" class="w-full px-3 py-2 text-sm bg-white dark:bg-slate-800 border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-white rounded-xl focus:ring-2 focus:ring-blue-500 focus:outline-none">
                                        <option value="ssl" <?= $formImapEnc === 'ssl' ? 'selected' : '' ?>>SSL / TLS (Port 993)</option>
                                        <option value="tls" <?= $formImapEnc === 'tls' ? 'selected' : '' ?>>STARTTLS (Port 143)</option>
                                        <option value="none" <?= $formImapEnc === 'none' ? 'selected' : '' ?>>Brak szyfrowania</option>
                                    </select>
                                </div>
                                <div>
                                    <label class="block text-xs font-bold text-slate-700 dark:text-slate-300 mb-1">Folder IMAP</label>
                                    <input type="text" name="folder" value="<?= e($formFolder) ?>" required
                                           class="w-full px-3 py-2 text-sm bg-white dark:bg-slate-800 border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-white rounded-xl focus:ring-2 focus:ring-blue-500 focus:outline-none">
                                </div>
                            </div>

                            <div>
                                <label class="block text-xs font-bold text-slate-700 dark:text-slate-300 mb-1">Login / Adres e-mail</label>
                                <input type="text" name="username" value="<?= e($formUsername) ?>" placeholder="dmarc@twojadomena.pl" required
                                       class="w-full px-3 py-2 text-sm bg-white dark:bg-slate-800 border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-white rounded-xl focus:ring-2 focus:ring-blue-500 focus:outline-none">
                            </div>

                            <div>
                                <label class="block text-xs font-bold text-slate-700 dark:text-slate-300 mb-1">
                                    Hasło <?= $editingAccount !== null ? '<span class="text-emerald-600 font-normal">(zostaw puste, aby zachować obecne)</span>' : '(lub hasło aplikacji)' ?>
                                </label>
                                <input type="password" name="password" placeholder="••••••••••••" <?= $editingAccount === null ? 'required' : '' ?>
                                       class="w-full px-3 py-2 text-sm bg-white dark:bg-slate-800 border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-white rounded-xl focus:ring-2 focus:ring-blue-500 focus:outline-none">
                            </div>

                            <div>
                                <label class="block text-xs font-bold text-slate-700 dark:text-slate-300 mb-1">
                                    Adres Webmaila (Roundcube / 2FA) <span class="text-slate-400 font-normal">(opcjonalnie)</span>
                                </label>
                                <input type="url" name="webmail_url" value="<?= e($formWebmailUrl) ?>" placeholder="https://webmail.twojadomena.pl"
                                       class="w-full px-3 py-2 text-sm bg-white dark:bg-slate-800 border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-white rounded-xl focus:ring-2 focus:ring-blue-500 focus:outline-none">
                                <p class="text-[11px] text-slate-500 dark:text-slate-400 mt-1">
                                    Adres panelu poczty WWW używany automatycznie w oknie autoryzacji <strong>Webmail 2FA</strong> dla tej skrzynki.
                                </p>
                            </div>

                            <!-- MODUŁ MFA / 2FA (TOTP BASE32 LUB RĘCZNY KOD 24H) -->
                            <div class="p-3.5 rounded-xl bg-slate-50 dark:bg-slate-800/70 border border-slate-200 dark:border-slate-700 space-y-3">
                                <div class="text-xs font-extrabold text-slate-800 dark:text-slate-100 flex items-center gap-1.5">
                                    <span>🔐 Uwierzytelnianie wieloskładnikowe (MFA / 2FA)</span>
                                </div>

                                <div>
                                    <label class="block text-[11px] font-bold text-slate-600 dark:text-slate-300 mb-1">Tryb obsługi MFA</label>
                                    <select name="mfa_mode" id="mfaModeSelect" onchange="toggleMfaFields()"
                                            class="w-full px-3 py-2 text-xs font-semibold bg-white dark:bg-slate-800 border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-white rounded-xl focus:ring-2 focus:ring-blue-500 focus:outline-none">
                                        <option value="none" <?= $formMfaMode === 'none' ? 'selected' : '' ?>>Brak (lub dedykowane Hasło Aplikacji)</option>
                                        <option value="totp_secret" <?= $formMfaMode === 'totp_secret' ? 'selected' : '' ?>>Automatyczny TOTP (Klucz sekretny Base32 z QR)</option>
                                        <option value="manual_24h" <?= $formMfaMode === 'manual_24h' ? 'selected' : '' ?>>Ręczny kod MFA raz na 24h (Alert + wpisanie w panelu)</option>
                                    </select>
                                </div>

                                <div id="mfaFormatWrapper" class="<?= $formMfaMode === 'none' ? 'hidden' : '' ?>">
                                    <label class="block text-[11px] font-bold text-slate-600 dark:text-slate-300 mb-1">Sposób przekazania kodu do serwera IMAP</label>
                                    <select name="mfa_format"
                                            class="w-full px-3 py-2 text-xs bg-white dark:bg-slate-800 border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-white rounded-xl focus:ring-2 focus:ring-blue-500 focus:outline-none">
                                        <option value="plus" <?= $formMfaFormat === 'plus' ? 'selected' : '' ?>>haslo+123456 (znak + przed kodem)</option>
                                        <option value="colon" <?= $formMfaFormat === 'colon' ? 'selected' : '' ?>>haslo:123456 (dwukropek przed kodem)</option>
                                        <option value="concat" <?= $formMfaFormat === 'concat' ? 'selected' : '' ?>>haslo123456 (bezpośrednio doklejony)</option>
                                        <option value="only_code" <?= $formMfaFormat === 'only_code' ? 'selected' : '' ?>>123456 (sam kod zamiast hasła)</option>
                                    </select>
                                </div>

                                <div id="mfaTotpSecretWrapper" class="<?= $formMfaMode === 'totp_secret' ? '' : 'hidden' ?>">
                                    <label class="block text-[11px] font-bold text-slate-600 dark:text-slate-300 mb-1">
                                        Klucz sekretny TOTP (Base32) <?= $hasSavedTotp ? '<span class="text-emerald-600 font-normal">(zapisany — zostaw puste, aby zachować)</span>' : '' ?>
                                    </label>
                                    <input type="text" name="totp_secret" placeholder="np. JBSWY3DPEHPK3PXP"
                                           class="w-full px-3 py-2 text-xs font-mono uppercase bg-white dark:bg-slate-800 border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-white rounded-xl focus:ring-2 focus:ring-blue-500 focus:outline-none">
                                    <p class="text-[11px] text-slate-500 dark:text-slate-400 mt-1">
                                        Wklej klucz tekstowy wyświetlany pod kodem QR podczas włączania 2FA — PHP samo wygeneruje aktualny kod 6-cyfrowy przy każdym połączeniu.
                                    </p>
                                </div>

                                <div id="mfaManualCodeWrapper" class="<?= $formMfaMode === 'manual_24h' ? '' : 'hidden' ?>">
                                    <label class="block text-[11px] font-bold text-slate-600 dark:text-slate-300 mb-1">
                                        Aktualny 6-cyfrowy kod MFA (ważny 24h)
                                    </label>
                                    <input type="text" name="manual_mfa_code" inputmode="numeric" maxlength="12" placeholder="np. 482910"
                                           class="w-full px-3 py-2 text-xs font-mono font-bold tracking-widest bg-white dark:bg-slate-800 border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-white rounded-xl focus:ring-2 focus:ring-blue-500 focus:outline-none">
                                    <p class="text-[11px] text-slate-500 dark:text-slate-400 mt-1">
                                        Po upływie 24 godzin aplikacja wyśle alert e-mail i pokaże pole szybkiego wpisania nowego kodu na Dashboardzie.
                                    </p>
                                </div>
                            </div>

                            <div class="space-y-2 pt-1">
                                <label class="flex items-center gap-2 text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
                                    <input type="checkbox" name="only_unseen" <?= $formOnlyUnseen ? 'checked' : '' ?> class="rounded text-blue-600">
                                    <span>Pobieraj tylko nieprzeczytane wiadomości (UNSEEN)</span>
                                </label>
                                <label class="flex items-center gap-2 text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
                                    <input type="checkbox" name="mark_seen" <?= $formMarkSeen ? 'checked' : '' ?> class="rounded text-blue-600">
                                    <span>Oznacz przetworzone maile jako przeczytane (\Seen)</span>
                                </label>
                            </div>

                            <div class="flex flex-col sm:flex-row gap-2">
                                <button type="submit"
                                        class="flex-1 py-2.5 px-4 rounded-xl <?= $editingAccount !== null ? 'bg-amber-600 hover:bg-amber-700' : 'bg-blue-600 hover:bg-blue-700' ?> text-white text-sm font-bold shadow-sm transition cursor-pointer">
                                    <?= $editingAccount !== null ? '💾 Zapisz zmiany konta' : 'Przetestuj połączenie i zapisz konto' ?>
                                </button>
                                <?php if ($editingAccount !== null): ?>
                                    <a href="?view=settings#imap-accounts-section"
                                       class="py-2.5 px-4 rounded-xl bg-slate-200 dark:bg-slate-800 hover:bg-slate-300 dark:hover:bg-slate-700 text-slate-800 dark:text-slate-200 text-sm font-bold text-center transition">
                                        Anuluj
                                    </a>
                                <?php endif; ?>
                            </div>
                        </form>
                    </div>

                    <div class="bg-white dark:bg-slate-900 rounded-2xl border border-slate-200 dark:border-slate-800 p-6 shadow-xs xl:col-span-2">
                        <h2 class="text-base font-extrabold text-slate-900 dark:text-white mb-4">Skonfigurowane skrzynki pocztowe (<?= count($mailAccounts) ?>)</h2>

                        <?php if ($mailAccounts === []): ?>
                            <div class="p-10 text-center border-2 border-dashed border-slate-200 dark:border-slate-700 rounded-2xl text-slate-400 text-sm">
                                Nie dodano jeszcze żadnego konta pocztowego.<br>
                                Użyj formularza po lewej stronie, aby podłączyć skrzynkę IMAP.
                            </div>
                        <?php else: ?>
                            <div class="space-y-4">
                                <?php foreach ($mailAccounts as $acc): ?>
                                    <div class="p-5 rounded-2xl border <?= ((int) $acc['is_active']) === 1 ? 'border-slate-200 dark:border-slate-700 bg-slate-50/60 dark:bg-slate-800/50' : 'border-slate-200 dark:border-slate-800 bg-slate-100/60 dark:bg-slate-950/60 opacity-75' ?>">
                                        <div class="flex flex-wrap items-start justify-between gap-4">
                                            <div>
                                                <div class="flex items-center gap-2.5">
                                                    <span class="px-2.5 py-0.5 rounded-full text-[11px] font-bold <?= ((int) $acc['is_active']) === 1 ? 'bg-emerald-100 dark:bg-emerald-950 text-emerald-800 dark:text-emerald-300' : 'bg-slate-200 dark:bg-slate-800 text-slate-600 dark:text-slate-400' ?>">
                                                        <?= ((int) $acc['is_active']) === 1 ? '● Aktywne' : '○ Wstrzymane' ?>
                                                    </span>
                                                    <h3 class="font-extrabold text-slate-900 dark:text-white text-base"><?= e((string) $acc['account_name']) ?></h3>
                                                    <?php
                                                        $accMfaMode = (string) ($acc['mfa_mode'] ?? 'none');
                                                        $accExpTs = (int) ($acc['manual_mfa_expires_at'] ?? 0);
                                                    ?>
                                                    <?php if ($accMfaMode === 'totp_secret'): ?>
                                                        <span class="px-2 py-0.5 rounded-full text-[11px] font-bold bg-indigo-100 dark:bg-indigo-950 text-indigo-800 dark:text-indigo-300 border border-indigo-200 dark:border-indigo-800">
                                                            🔐 MFA: Auto-TOTP
                                                        </span>
                                                    <?php elseif ($accMfaMode === 'manual_24h'): ?>
                                                        <?php $isMfaValid = ($accExpTs > time() && trim((string) ($acc['manual_mfa_code'] ?? '')) !== ''); ?>
                                                        <span class="px-2 py-0.5 rounded-full text-[11px] font-bold <?= $isMfaValid ? 'bg-emerald-100 dark:bg-emerald-950 text-emerald-800 dark:text-emerald-300' : 'bg-amber-100 dark:bg-amber-950 text-amber-800 dark:text-amber-300 border border-amber-300' ?>">
                                                            <?= $isMfaValid ? '🔐 MFA 24h: Ważne do ' . gmdate('H:i', $accExpTs) . ' UTC' : '⚠️ MFA 24h: Wymaga kodu' ?>
                                                        </span>
                                                    <?php endif; ?>
                                                </div>
                                                <div class="text-xs text-slate-600 dark:text-slate-300 mt-1.5 space-y-0.5">
                                                    <div>Login: <strong class="text-slate-800 dark:text-slate-100"><?= e((string) $acc['username']) ?></strong></div>
                                                    <div>
                                                        Serwer: <code class="bg-white dark:bg-slate-900 px-1.5 py-0.5 rounded border border-slate-200 dark:border-slate-700"><?= e((string) $acc['imap_host']) ?>:<?= (int) $acc['imap_port'] ?> (<?= strtoupper(e((string) $acc['imap_encryption'])) ?>)</code>
                                                        • Folder: <strong><?= e((string) $acc['folder']) ?></strong>
                                                        • Tryb: <strong><?= ((int) $acc['only_unseen']) === 1 ? 'Tylko nieprzeczytane (UNSEEN)' : 'Wszystkie (ALL)' ?></strong>
                                                    </div>
                                                    <?php if (trim((string) ($acc['webmail_url'] ?? '')) !== ''): ?>
                                                        <div>
                                                            Webmail 2FA: <code class="bg-white dark:bg-slate-900 px-1.5 py-0.5 rounded border border-slate-200 dark:border-slate-700 text-blue-700 dark:text-blue-300"><?= e((string) $acc['webmail_url']) ?></code>
                                                        </div>
                                                    <?php endif; ?>
                                                </div>
                                            </div>

                                            <div class="flex flex-wrap items-center gap-2">
                                                <form method="POST" onsubmit="event.preventDefault(); startImapSync('single', <?= (int) $acc['id'] ?>, <?= htmlspecialchars(json_encode((string) $acc['account_name'], JSON_UNESCAPED_UNICODE), ENT_QUOTES, 'UTF-8') ?>);" class="inline">
                                                    <input type="hidden" name="action" value="sync_account">
                                                    <input type="hidden" name="account_id" value="<?= (int) $acc['id'] ?>">
                                                    <button type="submit"
                                                            class="px-3 py-1.5 rounded-xl bg-blue-600 hover:bg-blue-700 text-white text-xs font-bold transition cursor-pointer">
                                                        📥 Pobierz teraz
                                                    </button>
                                                </form>

                                                <a href="?view=settings&edit_account=<?= (int) $acc['id'] ?>#imap-accounts-section"
                                                   class="px-3 py-1.5 rounded-xl <?= ($editingAccount !== null && (int) $editingAccount['id'] === (int) $acc['id']) ? 'bg-amber-500 text-white border-amber-500' : 'bg-white dark:bg-slate-800 hover:bg-amber-50 dark:hover:bg-amber-950/50 text-amber-700 dark:text-amber-300 border-slate-300 dark:border-slate-600' ?> border text-xs font-bold transition">
                                                    ✏️ Edytuj
                                                </a>

                                                <?php
                                                $accWmValid = WebmailAuthService::isWebmailAuthValid($acc, $appSettings, $currentPublicIp);
                                                $accWmBtnClass = $accWmValid
                                                    ? 'bg-emerald-50 dark:bg-emerald-950/50 hover:bg-emerald-100 dark:hover:bg-emerald-900/60 text-emerald-700 dark:text-emerald-300 border-emerald-300 dark:border-emerald-700'
                                                    : 'bg-rose-600 hover:bg-rose-700 text-white border-rose-600 shadow-sm';
                                                ?>
                                                <button type="button"
                                                        data-wm-account-btn="<?= (int) $acc['id'] ?>"
                                                        onclick="openWebmailAuthModal(<?= (int) $acc['id'] ?>, <?= htmlspecialchars(json_encode((string) $acc['account_name'], JSON_UNESCAPED_UNICODE), ENT_QUOTES, 'UTF-8') ?>, <?= htmlspecialchars(json_encode((string) $acc['username'], JSON_UNESCAPED_UNICODE), ENT_QUOTES, 'UTF-8') ?>, <?= htmlspecialchars(json_encode((string) $acc['password'], JSON_UNESCAPED_UNICODE), ENT_QUOTES, 'UTF-8') ?>, <?= trim((string) ($acc['totp_secret'] ?? '')) !== '' ? 'true' : 'false' ?>, <?= htmlspecialchars(json_encode((string) ($acc['webmail_url'] ?? ''), JSON_UNESCAPED_UNICODE), ENT_QUOTES, 'UTF-8') ?>)"
                                                        class="px-3 py-1.5 rounded-xl border text-xs font-bold transition cursor-pointer <?= $accWmBtnClass ?>"
                                                        title="<?= $accWmValid ? 'Webmail 2FA autoryzowany (<24h dla bieżącego IP)' : 'Brak ważnej autoryzacji Webmail 2FA (minęło 24h lub zmieniło się IP)' ?>">
                                                    🌐 Webmail 2FA
                                                </button>

                                                <form method="POST" class="inline">
                                                    <input type="hidden" name="action" value="toggle_account">
                                                    <input type="hidden" name="account_id" value="<?= (int) $acc['id'] ?>">
                                                    <button type="submit"
                                                            class="px-3 py-1.5 rounded-xl bg-white dark:bg-slate-800 hover:bg-slate-100 dark:hover:bg-slate-700 text-slate-700 dark:text-slate-200 border border-slate-300 dark:border-slate-600 text-xs font-bold transition cursor-pointer">
                                                        <?= ((int) $acc['is_active']) === 1 ? 'Wstrzymaj' : 'Wznów' ?>
                                                    </button>
                                                </form>

                                                <form method="POST" onsubmit="return confirm('Usunąć to konto pocztowe?');" class="inline">
                                                    <input type="hidden" name="action" value="delete_account">
                                                    <input type="hidden" name="account_id" value="<?= (int) $acc['id'] ?>">
                                                    <button type="submit"
                                                            class="px-3 py-1.5 rounded-xl bg-white dark:bg-slate-800 hover:bg-rose-50 dark:hover:bg-rose-950/60 text-rose-600 dark:text-rose-400 border border-slate-300 dark:border-slate-600 hover:border-rose-200 text-xs font-bold transition cursor-pointer">
                                                        Usuń
                                                    </button>
                                                </form>
                                            </div>
                                        </div>

                                        <?php if (((string) ($acc['mfa_mode'] ?? 'none')) === 'manual_24h' || ((int) ($acc['mfa_required_alert'] ?? 0)) === 1): ?>
                                            <form method="POST" action="?view=settings#imap-accounts-section" class="mt-3 pt-3 border-t border-amber-200 dark:border-amber-800/60 flex flex-wrap items-center justify-between gap-2">
                                                <input type="hidden" name="action" value="submit_mfa_code">
                                                <input type="hidden" name="account_id" value="<?= (int) $acc['id'] ?>">
                                                <input type="hidden" name="sync_immediately" value="1">
                                                <span class="text-xs font-bold text-amber-800 dark:text-amber-300">🔐 Odśwież sesję MFA (24h):</span>
                                                <div class="flex items-center gap-2">
                                                    <input type="text" name="mfa_code" inputmode="numeric" maxlength="12" placeholder="Kod 6 cyfr" required
                                                           class="w-32 px-2.5 py-1 text-xs font-mono font-bold tracking-widest text-center bg-white dark:bg-slate-900 border border-amber-400 dark:border-amber-600 text-slate-900 dark:text-white rounded-lg focus:outline-none">
                                                    <button type="submit"
                                                            class="px-3 py-1 rounded-lg bg-amber-600 hover:bg-amber-700 text-white text-xs font-bold transition cursor-pointer">
                                                        Zatwierdź kod
                                                    </button>
                                                </div>
                                            </form>
                                        <?php endif; ?>

                                        <div class="mt-3 pt-3 border-t border-slate-200/80 dark:border-slate-700/80 flex flex-wrap items-center justify-between gap-2 text-xs text-slate-500 dark:text-slate-400">
                                            <div>
                                                Ostatnia synchronizacja: <strong class="text-slate-700 dark:text-slate-200"><?= e((string) ($acc['last_sync_at'] ?? 'Nigdy')) ?></strong>
                                            </div>
                                            <div>
                                                Status: <span class="font-semibold text-slate-700 dark:text-slate-200"><?= e((string) ($acc['last_sync_status'] ?? 'Oczekuje na pierwszą synchronizację')) ?></span>
                                            </div>
                                        </div>
                                    </div>
                                <?php endforeach; ?>
                            </div>
                        <?php endif; ?>
                    </div>
                </div>
            </div>

        <?php elseif ($view === 'report' && $selectedReport !== null): ?>
            <!-- ===================================================================== -->
            <!-- WIDOK: SZCZEGÓŁOWY RAPORT DMARC (PO KLIKNIĘCIU Z KALENDARZA)          -->
            <!-- ===================================================================== -->
            <div class="bg-white dark:bg-slate-900 rounded-2xl border border-slate-200 dark:border-slate-800 p-6 sm:p-8 shadow-xs">
                <div class="flex flex-col xl:flex-row xl:items-center justify-between gap-4 border-b border-slate-200 dark:border-slate-800 pb-6 mb-6">
                    <div>
                        <div class="flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400 mb-1">
                            <a href="?view=dashboard&range=<?= e($statsRange) ?>" class="text-blue-600 dark:text-blue-400 hover:underline font-semibold">← Powrót do Dashboardu</a>
                            <span>•</span>
                            <span>Data raportu: <strong class="text-slate-700 dark:text-slate-200"><?= e($selectedReport->reportDate) ?></strong></span>
                        </div>
                        <h1 class="text-2xl sm:text-3xl font-extrabold text-slate-900 dark:text-white flex flex-wrap items-center gap-3">
                            <?= e($selectedReport->domain) ?>
                            <?php if ($selectedReport->securityStatus === 'SECURE'): ?>
                                <span class="text-xs px-3 py-1 rounded-full bg-emerald-100 dark:bg-emerald-950 text-emerald-800 dark:text-emerald-300 border border-emerald-200 dark:border-emerald-800 font-bold">🟢 Raport OK</span>
                            <?php elseif ($selectedReport->securityStatus === 'WARNING_INFO'): ?>
                                <span class="text-xs px-3 py-1 rounded-full bg-amber-100 dark:bg-amber-950 text-amber-800 dark:text-amber-300 border border-amber-200 dark:border-amber-800 font-bold">🟡 OK (Uwaga informacyjna ARC)</span>
                            <?php else: ?>
                                <span class="text-xs px-3 py-1 rounded-full bg-rose-100 dark:bg-rose-950 text-rose-800 dark:text-rose-300 border border-rose-200 dark:border-rose-800 font-bold">🚨 Wykryto błędy uwierzytelniania</span>
                            <?php endif; ?>
                        </h1>
                        <p class="text-xs text-slate-500 dark:text-slate-400 mt-1.5">
                            Dostawca raportujący: <strong class="text-slate-700 dark:text-slate-200"><?= e($selectedReport->orgName) ?></strong> •
                            ID: <code class="bg-slate-100 dark:bg-slate-800 px-1.5 py-0.5 rounded text-slate-700 dark:text-slate-300"><?= e($selectedReport->reportId) ?></code> •
                            Okres: <?= e($selectedReport->dateRange) ?>
                        </p>
                    </div>

                    <div class="flex items-center gap-3">
                        <div class="grid grid-cols-3 gap-2.5 text-center">
                            <div class="bg-slate-50 dark:bg-slate-800 px-4 py-2.5 rounded-xl border border-slate-200 dark:border-slate-700">
                                <div class="text-[11px] font-semibold text-slate-500 dark:text-slate-400">Wiadomości</div>
                                <div class="text-xl font-extrabold text-slate-900 dark:text-white"><?= $selectedReport->totalMessages ?></div>
                            </div>
                            <div class="bg-emerald-50/70 dark:bg-emerald-950/50 px-4 py-2.5 rounded-xl border border-emerald-200 dark:border-emerald-800">
                                <div class="text-[11px] font-semibold text-emerald-700 dark:text-emerald-300">Zgodne (PASS)</div>
                                <div class="text-xl font-extrabold text-emerald-600 dark:text-emerald-400"><?= $selectedReport->passedMessages ?></div>
                            </div>
                            <div class="bg-rose-50/70 dark:bg-rose-950/50 px-4 py-2.5 rounded-xl border border-rose-200 dark:border-rose-800">
                                <div class="text-[11px] font-semibold text-rose-700 dark:text-rose-300">Odrzucone / Fail</div>
                                <div class="text-xl font-extrabold text-rose-600 dark:text-rose-400"><?= $selectedReport->failedMessages ?></div>
                            </div>
                        </div>

                        <form method="POST" onsubmit="return confirm('Czy na pewno usunąć ten raport z bazy?');">
                            <input type="hidden" name="action" value="delete_report">
                            <input type="hidden" name="report_id" value="<?= (int) $selectedReport->id ?>">
                            <button type="submit" class="p-3 rounded-xl border border-slate-200 dark:border-slate-700 text-slate-400 hover:text-rose-600 hover:border-rose-200 hover:bg-rose-50 dark:hover:bg-rose-950/50 transition cursor-pointer" title="Usuń raport">
                                🗑️
                            </button>
                        </form>
                    </div>
                </div>

                <!-- 1. Polityka DNS -->
                <div class="mb-8">
                    <h2 class="text-xs font-bold uppercase tracking-wider text-slate-500 dark:text-slate-400 mb-3">
                        1. Opublikowana polityka DMARC domeny (DNS)
                    </h2>
                    <div class="overflow-x-auto rounded-xl border border-slate-200 dark:border-slate-800">
                        <table class="w-full text-sm text-left">
                            <thead class="bg-slate-50 dark:bg-slate-800/80 text-slate-500 dark:text-slate-400 text-xs uppercase border-b border-slate-200 dark:border-slate-800">
                                <tr>
                                    <th class="px-4 py-3">Parametr</th>
                                    <th class="px-4 py-3">Wartość</th>
                                    <th class="px-4 py-3">Ocena ekspercka</th>
                                </tr>
                            </thead>
                            <tbody class="divide-y divide-slate-200 dark:divide-slate-800">
                                <tr>
                                    <td class="px-4 py-3 font-semibold text-slate-800 dark:text-slate-200">Polityka główna (<code>p</code>)</td>
                                    <td class="px-4 py-3"><code class="px-2 py-0.5 rounded bg-blue-50 dark:bg-blue-950 text-blue-700 dark:text-blue-300 font-bold"><?= e($selectedReport->policyP) ?></code></td>
                                    <td class="px-4 py-3 text-slate-600 dark:text-slate-300"><?= e($selectedReport->policyEvaluation) ?></td>
                                </tr>
                                <tr>
                                    <td class="px-4 py-3 font-semibold text-slate-800 dark:text-slate-200">Polityka subdomen (<code>sp</code>)</td>
                                    <td class="px-4 py-3"><code class="px-2 py-0.5 rounded bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-300 font-bold"><?= e($selectedReport->policySp) ?></code></td>
                                    <td class="px-4 py-3 text-slate-600 dark:text-slate-300">Ochrona subdomen przed nieautoryzowaną wysyłką</td>
                                </tr>
                                <tr>
                                    <td class="px-4 py-3 font-semibold text-slate-800 dark:text-slate-200">Zakres egzekwowania (<code>pct</code>)</td>
                                    <td class="px-4 py-3"><code class="px-2 py-0.5 rounded bg-emerald-50 dark:bg-emerald-950 text-emerald-700 dark:text-emerald-300 font-bold"><?= $selectedReport->pct ?>%</code></td>
                                    <td class="px-4 py-3 text-slate-600 dark:text-slate-300"><?= $selectedReport->pct === 100 ? '🟢 Pełne zastosowanie polityki dla 100% wiadomości' : '🟡 Częściowe filtrowanie ruchu' ?></td>
                                </tr>
                                <tr>
                                    <td class="px-4 py-3 font-semibold text-slate-800 dark:text-slate-200">Tryb dopasowania (Alignment)</td>
                                    <td class="px-4 py-3"><code class="text-slate-700 dark:text-slate-300">adkim=<?= e($selectedReport->adkim) ?>, aspf=<?= e($selectedReport->aspf) ?></code></td>
                                    <td class="px-4 py-3 text-slate-600 dark:text-slate-300"><?= ($selectedReport->adkim === 'r' ? 'Relaxed (dopuszczalne subdomeny)' : 'Strict (ścisła zgodność domeny)') ?></td>
                                </tr>
                            </tbody>
                        </table>
                    </div>
                </div>

                <!-- 2. Rekordy źródeł IP + OSINT + Kraj -->
                <div>
                    <h2 class="text-xs font-bold uppercase tracking-wider text-slate-500 dark:text-slate-400 mb-3">
                        2. Audyt serwerów wysyłających (SPF / DKIM / GeoIP / OSINT)
                    </h2>
                    <div class="space-y-4">
                        <?php foreach ($selectedReport->records as $rec): ?>
                            <?php
                                $osint = IpIntelligenceService::getOsintLinks($rec['ip']);
                                $flag = IpIntelligenceService::countryFlag($rec['country_code']);
                            ?>
                            <div class="p-5 rounded-2xl bg-slate-50/70 dark:bg-slate-800/40 border <?= $rec['is_pass'] ? 'border-slate-200 dark:border-slate-800' : 'border-rose-300 dark:border-rose-800 bg-rose-50/30 dark:bg-rose-950/20' ?>">
                                <div class="flex flex-wrap items-center justify-between gap-3 pb-3 mb-3 border-b border-slate-200/80 dark:border-slate-700/80">
                                    <div>
                                        <div class="flex flex-wrap items-center gap-2">
                                            <span class="text-lg" title="<?= e($rec['country_name']) ?>"><?= $flag ?></span>
                                            <strong class="text-base text-slate-900 dark:text-white font-mono"><?= e($rec['ip']) ?></strong>
                                            <span class="text-xs px-2 py-0.5 rounded-md bg-white dark:bg-slate-800 border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 font-medium">
                                                <?= e($rec['country_name']) ?> (<?= e($rec['country_code']) ?>)
                                            </span>
                                            <span class="text-xs text-slate-500 dark:text-slate-400">(<?= e($rec['hostname']) ?>)</span>
                                        </div>

                                        <div class="flex flex-wrap items-center gap-2 mt-2">
                                            <a href="<?= e($osint['abuse']) ?>" target="_blank" rel="noopener noreferrer"
                                               class="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg text-[11px] font-bold bg-white dark:bg-slate-800 border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:border-amber-500 hover:text-amber-700 dark:hover:text-amber-400 transition">
                                                🛡️ AbuseIPDB ↗
                                            </a>
                                            <a href="<?= e($osint['whois']) ?>" target="_blank" rel="noopener noreferrer"
                                               class="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg text-[11px] font-bold bg-white dark:bg-slate-800 border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:border-blue-500 hover:text-blue-700 dark:hover:text-blue-400 transition">
                                                🔍 WHOIS ↗
                                            </a>
                                            <a href="<?= e($osint['virustotal']) ?>" target="_blank" rel="noopener noreferrer"
                                               class="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg text-[11px] font-bold bg-white dark:bg-slate-800 border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:border-indigo-500 hover:text-indigo-700 dark:hover:text-indigo-400 transition">
                                                🧬 VirusTotal ↗
                                            </a>
                                        </div>
                                    </div>

                                    <div class="flex flex-wrap items-center gap-2 text-xs font-bold">
                                        <span class="px-2.5 py-1 rounded-lg bg-white dark:bg-slate-800 border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200">
                                            Wiadomości: <?= $rec['count'] ?>
                                        </span>
                                        <span class="px-2.5 py-1 rounded-lg <?= $rec['spf'] === 'pass' ? 'bg-emerald-100 dark:bg-emerald-950 text-emerald-800 dark:text-emerald-300' : 'bg-rose-100 dark:bg-rose-950 text-rose-800 dark:text-rose-300' ?>">
                                            SPF: <?= strtoupper(e($rec['spf'])) ?>
                                        </span>
                                        <span class="px-2.5 py-1 rounded-lg <?= $rec['dkim'] === 'pass' ? 'bg-emerald-100 dark:bg-emerald-950 text-emerald-800 dark:text-emerald-300' : 'bg-rose-100 dark:bg-rose-950 text-rose-800 dark:text-rose-300' ?>">
                                            DKIM: <?= strtoupper(e($rec['dkim'])) ?>
                                        </span>
                                        <span class="px-2.5 py-1 rounded-lg bg-slate-200/80 dark:bg-slate-800 text-slate-700 dark:text-slate-300">
                                            Disposition: <?= e($rec['disposition']) ?>
                                        </span>
                                        <?php if ($rec['arc_fail']): ?>
                                            <span class="px-2.5 py-1 rounded-lg bg-amber-100 dark:bg-amber-950 text-amber-800 dark:text-amber-300 border border-amber-200 dark:border-amber-800">
                                                🟡 ARC: FAIL
                                            </span>
                                        <?php endif; ?>
                                    </div>
                                </div>

                                <div class="grid md:grid-cols-2 gap-4 text-xs text-slate-600 dark:text-slate-300 mb-3">
                                    <div>
                                        <span class="text-slate-400 block">Nagłówek From (Header From):</span>
                                        <strong class="text-slate-800 dark:text-slate-100"><?= e($rec['header_from']) ?></strong>
                                    </div>
                                    <div>
                                        <span class="text-slate-400 block">Weryfikacja domenowa:</span>
                                        DKIM: <code class="text-slate-800 dark:text-slate-200"><?= e($rec['auth_dkim_domain']) ?></code> (<?= e($rec['auth_dkim_result']) ?>) •
                                        SPF: <code class="text-slate-800 dark:text-slate-200"><?= e($rec['auth_spf_domain']) ?></code> (<?= e($rec['auth_spf_result']) ?>)
                                    </div>
                                </div>

                                <div class="p-3.5 rounded-xl text-xs leading-relaxed <?= match ($rec['verdict']['level']) {
                                    'ok' => 'bg-emerald-50 dark:bg-emerald-950/50 border border-emerald-200 dark:border-emerald-800 text-emerald-900 dark:text-emerald-200',
                                    'warn' => 'bg-amber-50 dark:bg-amber-950/50 border border-amber-200 dark:border-amber-800 text-amber-900 dark:text-amber-200',
                                    default => 'bg-rose-50 dark:bg-rose-950/50 border border-rose-200 dark:border-rose-800 text-rose-900 dark:text-rose-200',
                                } ?>">
                                    <strong class="block mb-1"><?= e($rec['verdict']['title']) ?></strong>
                                    <?= e($rec['verdict']['description']) ?>
                                </div>
                            </div>
                        <?php endforeach; ?>
                    </div>
                </div>
            </div>

        <?php else: ?>
            <!-- ===================================================================== -->
            <!-- WIDOK: ZUNIFIKOWANY, SZEROKI DASHBOARD & STATYSTYKI OSINT IP          -->
            <!-- ===================================================================== -->
            <?php
                $kpi = $analytics['kpi'];
                $totalMsgs = (int) $kpi['total_messages'];
                $passedMsgs = (int) $kpi['passed_messages'];
                $failedMsgs = (int) $kpi['failed_messages'];
                $passRate = $totalMsgs > 0 ? round(($passedMsgs / $totalMsgs) * 100, 1) : 100.0;
            ?>

            <div class="flex flex-col sm:flex-row sm:items-center justify-between gap-4 mb-5">
                <div>
                    <h1 class="text-2xl font-extrabold text-slate-900 dark:text-white">
                        📊 Centrum Bezpieczeństwa DMARC &amp; OSINT IP
                    </h1>
                    <p class="text-sm text-slate-500 dark:text-slate-400 mt-0.5">
                        Pełny podgląd raportów, trendów dziennych, geolokalizacji nadawców oraz reputacji adresów IP.
                    </p>
                </div>

                <!-- Filtr okresu czasu -->
                <div class="inline-flex items-center bg-white dark:bg-slate-900 p-1 rounded-xl border border-slate-200 dark:border-slate-800 shadow-xs self-start">
                    <?php
                        $ranges = [
                            '3d' => 'Ostatnie 3 dni',
                            '7d' => '7 dni',
                            '30d' => '30 dni',
                            'all' => 'Wszystkie',
                        ];
                    ?>
                    <?php foreach ($ranges as $rKey => $rLabel): ?>
                        <?php $isActiveRange = ($statsRange === $rKey); ?>
                        <a href="?view=dashboard&range=<?= $rKey ?>"
                           class="px-3 py-1.5 rounded-lg text-xs font-bold transition <?= $isActiveRange ? 'bg-blue-600 text-white shadow-xs' : 'text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white' ?>">
                            <?= $rLabel ?>
                        </a>
                    <?php endforeach; ?>
                </div>
            </div>

            <!-- 5 KART KPI -->
            <div class="grid grid-cols-2 md:grid-cols-3 xl:grid-cols-5 gap-4 mb-6">
                <div class="bg-white dark:bg-slate-900 p-5 rounded-2xl border border-slate-200 dark:border-slate-800 shadow-xs">
                    <div class="text-xs font-bold uppercase tracking-wider text-slate-400">Raporty w bazie</div>
                    <div class="text-2xl font-black text-slate-900 dark:text-white mt-1"><?= (int) $kpi['reports_count'] ?></div>
                    <div class="text-xs text-slate-500 dark:text-slate-400 mt-1">Domeny: <?= (int) $kpi['domains_count'] ?></div>
                </div>

                <div class="bg-white dark:bg-slate-900 p-5 rounded-2xl border border-slate-200 dark:border-slate-800 shadow-xs">
                    <div class="text-xs font-bold uppercase tracking-wider text-slate-400">Wszystkie maile</div>
                    <div class="text-2xl font-black text-slate-900 dark:text-white mt-1"><?= number_format($totalMsgs, 0, ',', ' ') ?></div>
                    <div class="text-xs text-slate-500 dark:text-slate-400 mt-1">Przeanalizowany ruch</div>
                </div>

                <div class="bg-white dark:bg-slate-900 p-5 rounded-2xl border border-emerald-200 dark:border-emerald-900 shadow-xs">
                    <div class="text-xs font-bold uppercase tracking-wider text-emerald-600 dark:text-emerald-400">Zgodne (PASS)</div>
                    <div class="text-2xl font-black text-emerald-600 dark:text-emerald-400 mt-1"><?= number_format($passedMsgs, 0, ',', ' ') ?></div>
                    <div class="text-xs text-emerald-700 dark:text-emerald-300 mt-1">Autoryzowana poczta</div>
                </div>

                <div class="bg-white dark:bg-slate-900 p-5 rounded-2xl border border-rose-200 dark:border-rose-900 shadow-xs">
                    <div class="text-xs font-bold uppercase tracking-wider text-rose-600 dark:text-rose-400">Odrzucone / Fail</div>
                    <div class="text-2xl font-black text-rose-600 dark:text-rose-400 mt-1"><?= number_format($failedMsgs, 0, ',', ' ') ?></div>
                    <div class="text-xs text-rose-700 dark:text-rose-300 mt-1">Podejrzane / Spoofing</div>
                </div>

                <div class="bg-white dark:bg-slate-900 p-5 rounded-2xl border border-blue-200 dark:border-blue-900 shadow-xs col-span-2 md:col-span-1">
                    <div class="text-xs font-bold uppercase tracking-wider text-blue-600 dark:text-blue-400">Wskaźnik DMARC</div>
                    <div class="text-2xl font-black text-blue-600 dark:text-blue-400 mt-1"><?= $passRate ?>%</div>
                    <div class="text-xs text-slate-500 dark:text-slate-400 mt-1">Skuteczność uwierzytelniania</div>
                </div>
            </div>

            <!-- WYKRESY -->
            <div class="grid grid-cols-1 xl:grid-cols-3 gap-6 mb-6">
                <div class="bg-white dark:bg-slate-900 p-6 rounded-2xl border border-slate-200 dark:border-slate-800 shadow-xs xl:col-span-2">
                    <div class="flex items-center justify-between mb-4">
                        <h3 class="text-sm font-bold text-slate-800 dark:text-slate-100">Wolumen wiadomości w czasie (PASS vs FAIL)</h3>
                        <span class="text-xs text-slate-400">Podział dzienny</span>
                    </div>
                    <div class="h-72">
                        <canvas id="dailyTrendChart"></canvas>
                    </div>
                </div>

                <div class="bg-white dark:bg-slate-900 p-6 rounded-2xl border border-slate-200 dark:border-slate-800 shadow-xs flex flex-col justify-between">
                    <div>
                        <h3 class="text-sm font-bold text-slate-800 dark:text-slate-100 mb-4">Zgodność DMARC (PASS / FAIL)</h3>
                        <div class="h-48">
                            <canvas id="passFailDoughnut"></canvas>
                        </div>
                    </div>
                    <div class="mt-4 pt-4 border-t border-slate-100 dark:border-slate-800">
                        <div class="text-xs font-bold text-slate-500 dark:text-slate-400 uppercase mb-2">Główni raportujący (ISP)</div>
                        <div class="space-y-1.5">
                            <?php foreach (array_slice($analytics['top_orgs'], 0, 3) as $org): ?>
                                <div class="flex items-center justify-between text-xs">
                                    <span class="font-medium text-slate-700 dark:text-slate-300 truncate"><?= e((string) $org['org_name']) ?></span>
                                    <span class="font-bold text-slate-900 dark:text-white"><?= (int) $org['total'] ?> szt.</span>
                                </div>
                            <?php endforeach; ?>
                            <?php if ($analytics['top_orgs'] === []): ?>
                                <div class="text-xs text-slate-400">Brak danych</div>
                            <?php endif; ?>
                        </div>
                    </div>
                </div>
            </div>

            <!-- KRAJE + SZEROKA TABELA ANALIZY ADRESÓW IP I OSINT (W PEŁNI MIESZCZĄCA SIĘ) -->
            <div class="grid grid-cols-1 2xl:grid-cols-12 gap-6 mb-6">
                <div class="bg-white dark:bg-slate-900 p-6 rounded-2xl border border-slate-200 dark:border-slate-800 shadow-xs 2xl:col-span-4">
                    <h3 class="text-sm font-bold text-slate-800 dark:text-slate-100 mb-4">Pochodzenie ruchu według krajów</h3>
                    <div class="h-60 mb-4">
                        <canvas id="countriesChart"></canvas>
                    </div>
                    <div class="space-y-2 max-h-60 overflow-y-auto pr-1">
                        <?php foreach ($analytics['countries'] as $c): ?>
                            <div class="flex items-center justify-between text-xs p-2.5 rounded-xl bg-slate-50 dark:bg-slate-800/70 border border-slate-100 dark:border-slate-800">
                                <div class="flex items-center gap-2 font-semibold text-slate-800 dark:text-slate-200">
                                    <span class="text-base"><?= IpIntelligenceService::countryFlag((string) $c['country_code']) ?></span>
                                    <span><?= e((string) $c['country_name']) ?></span>
                                </div>
                                <div class="text-right">
                                    <span class="font-bold text-slate-900 dark:text-white"><?= (int) $c['total_msgs'] ?></span>
                                    <span class="text-[11px] text-slate-400 ml-1">(FAIL: <?= (int) $c['failed_msgs'] ?>)</span>
                                </div>
                            </div>
                        <?php endforeach; ?>
                        <?php if ($analytics['countries'] === []): ?>
                            <div class="text-xs text-slate-400 text-center py-4">Brak danych geolokalizacyjnych</div>
                        <?php endif; ?>
                    </div>
                </div>

                <div class="bg-white dark:bg-slate-900 p-6 rounded-2xl border border-slate-200 dark:border-slate-800 shadow-xs 2xl:col-span-8">
                    <div class="flex flex-col sm:flex-row sm:items-center justify-between gap-2 mb-4">
                        <div>
                            <h3 class="text-base font-bold text-slate-800 dark:text-slate-100">Analiza adresów IP nadawców i reputacja OSINT</h3>
                            <p class="text-xs text-slate-500 dark:text-slate-400">Kompletna tabela źródeł wysyłki z bezpośrednim podglądem w AbuseIPDB, WHOIS oraz VirusTotal.</p>
                        </div>
                    </div>

                    <div class="overflow-x-auto rounded-xl border border-slate-200 dark:border-slate-800">
                        <table class="w-full text-xs text-left">
                            <thead class="bg-slate-50 dark:bg-slate-800/80 text-slate-500 dark:text-slate-400 uppercase border-b border-slate-200 dark:border-slate-800">
                                <tr>
                                    <th class="px-4 py-3.5">Adres IP / Hostname</th>
                                    <th class="px-4 py-3.5">Kraj</th>
                                    <th class="px-4 py-3.5 text-right">Ilość</th>
                                    <th class="px-4 py-3.5">Wynik (SPF / DKIM)</th>
                                    <th class="px-4 py-3.5">Sprawdź reputację IP (OSINT)</th>
                                </tr>
                            </thead>
                            <tbody class="divide-y divide-slate-200 dark:divide-slate-800">
                                <?php if ($analytics['top_ips'] === []): ?>
                                    <tr>
                                        <td colspan="5" class="px-4 py-8 text-center text-slate-400">
                                            Brak rekordów IP w wybranym przedziale czasu. Wgraj raporty DMARC lub skonfiguruj IMAP w Ustawieniach.
                                        </td>
                                    </tr>
                                <?php else: ?>
                                    <?php foreach ($analytics['top_ips'] as $ipRow): ?>
                                        <?php
                                            $ip = (string) $ipRow['source_ip'];
                                            $osint = IpIntelligenceService::getOsintLinks($ip);
                                            $tot = (int) $ipRow['total_msgs'];
                                            $pass = (int) $ipRow['passed_msgs'];
                                            $fail = (int) $ipRow['failed_msgs'];
                                            $spfOk = ((int) $ipRow['spf_pass_msgs']) > 0;
                                            $dkimOk = ((int) $ipRow['dkim_pass_msgs']) > 0;
                                        ?>
                                        <tr class="hover:bg-slate-50/80 dark:hover:bg-slate-800/50 transition">
                                            <td class="px-4 py-3.5">
                                                <div class="font-mono font-bold text-slate-900 dark:text-white text-sm"><?= e($ip) ?></div>
                                                <div class="text-[11px] text-slate-400 break-all" title="<?= e((string) $ipRow['hostname']) ?>">
                                                    <?= e((string) $ipRow['hostname']) ?>
                                                </div>
                                            </td>
                                            <td class="px-4 py-3.5 whitespace-nowrap">
                                                <span class="text-base mr-1"><?= IpIntelligenceService::countryFlag((string) $ipRow['country_code']) ?></span>
                                                <span class="font-medium text-slate-700 dark:text-slate-300"><?= e((string) $ipRow['country_name']) ?></span>
                                            </td>
                                            <td class="px-4 py-3.5 text-right whitespace-nowrap">
                                                <div class="font-extrabold text-slate-900 dark:text-white text-sm"><?= $tot ?> szt.</div>
                                                <div class="text-[11px]">
                                                    <span class="text-emerald-600 dark:text-emerald-400 font-semibold"><?= $pass ?> OK</span> /
                                                    <span class="text-rose-600 dark:text-rose-400 font-semibold"><?= $fail ?> Fail</span>
                                                </div>
                                            </td>
                                            <td class="px-4 py-3.5 whitespace-nowrap">
                                                <div class="flex items-center gap-1.5">
                                                    <span class="px-2 py-0.5 rounded font-bold <?= $spfOk ? 'bg-emerald-100 dark:bg-emerald-950 text-emerald-800 dark:text-emerald-300' : 'bg-rose-100 dark:bg-rose-950 text-rose-800 dark:text-rose-300' ?>">
                                                        SPF <?= $spfOk ? 'PASS' : 'FAIL' ?>
                                                    </span>
                                                    <span class="px-2 py-0.5 rounded font-bold <?= $dkimOk ? 'bg-emerald-100 dark:bg-emerald-950 text-emerald-800 dark:text-emerald-300' : 'bg-rose-100 dark:bg-rose-950 text-rose-800 dark:text-rose-300' ?>">
                                                        DKIM <?= $dkimOk ? 'PASS' : 'FAIL' ?>
                                                    </span>
                                                </div>
                                            </td>
                                            <td class="px-4 py-3.5 whitespace-nowrap">
                                                <div class="flex items-center gap-2">
                                                    <a href="<?= e($osint['abuse']) ?>" target="_blank" rel="noopener noreferrer"
                                                       class="px-2.5 py-1 rounded-lg bg-amber-50 dark:bg-amber-950/60 hover:bg-amber-100 dark:hover:bg-amber-900/60 text-amber-800 dark:text-amber-300 border border-amber-200 dark:border-amber-800 font-bold transition">
                                                        🛡️ AbuseIPDB ↗
                                                    </a>
                                                    <a href="<?= e($osint['whois']) ?>" target="_blank" rel="noopener noreferrer"
                                                       class="px-2.5 py-1 rounded-lg bg-blue-50 dark:bg-blue-950/60 hover:bg-blue-100 dark:hover:bg-blue-900/60 text-blue-800 dark:text-blue-300 border border-blue-200 dark:border-blue-800 font-bold transition">
                                                        🔍 WHOIS ↗
                                                    </a>
                                                    <a href="<?= e($osint['virustotal']) ?>" target="_blank" rel="noopener noreferrer"
                                                       class="px-2.5 py-1 rounded-lg bg-indigo-50 dark:bg-indigo-950/60 hover:bg-indigo-100 dark:hover:bg-indigo-900/60 text-indigo-800 dark:text-indigo-300 border border-indigo-200 dark:border-indigo-800 font-bold transition">
                                                        🧬 VirusTotal ↗
                                                    </a>
                                                </div>
                                            </td>
                                        </tr>
                                    <?php endforeach; ?>
                                <?php endif; ?>
                            </tbody>
                        </table>
                    </div>
                </div>
            </div>
        <?php endif; ?>
    </main>
</div>

<!-- MODAL: Wgrywanie wielu raportów naraz -->
<div id="uploadModal" class="hidden fixed inset-0 z-50 bg-slate-900/60 backdrop-blur-xs flex items-center justify-center p-4">
    <div class="bg-white dark:bg-slate-900 rounded-3xl max-w-xl w-full p-6 sm:p-8 shadow-2xl border border-slate-200 dark:border-slate-800">
        <div class="flex items-center justify-between mb-4">
            <h2 class="text-xl font-extrabold text-slate-900 dark:text-white">Import raportów DMARC</h2>
            <button type="button" onclick="document.getElementById('uploadModal').classList.add('hidden')"
                    class="p-2 rounded-xl text-slate-400 hover:text-slate-700 dark:hover:text-white hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer">✕</button>
        </div>

        <p class="text-sm text-slate-600 dark:text-slate-300 mb-5">
            Wybierz <strong>jeden lub wiele plików naraz</strong> (<code class="bg-slate-100 dark:bg-slate-800 px-1.5 py-0.5 rounded">.zip</code>, <code class="bg-slate-100 dark:bg-slate-800 px-1.5 py-0.5 rounded">.xml.gz</code>, <code class="bg-slate-100 dark:bg-slate-800 px-1.5 py-0.5 rounded">.xml</code>).
            Wszystkie raporty zostaną automatycznie rozpakowane, zgeolokalizowane i zapisane w bazie SQLite.
        </p>

        <form method="POST" enctype="multipart/form-data">
            <input type="hidden" name="action" value="upload">
            <label class="flex flex-col items-center justify-center w-full h-48 border-2 border-dashed border-blue-300 dark:border-blue-700 hover:border-blue-600 rounded-2xl bg-blue-50/40 dark:bg-blue-950/20 hover:bg-blue-50 dark:hover:bg-blue-950/40 transition cursor-pointer group">
                <div class="flex flex-col items-center justify-center pt-5 pb-6 text-center px-4">
                    <svg class="w-11 h-11 mb-3 text-blue-500 group-hover:scale-105 transition" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                        <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M7 16a4 4 0 01-.88-7.903A5 5 0 1115.9 6L16 6a5 5 0 011 9.9M15 13l-3-3m0 0l-3 3m3-3v12"/>
                    </svg>
                    <p class="text-sm font-bold text-slate-800 dark:text-slate-100">Kliknij i zaznacz wiele plików raportów</p>
                    <p class="text-xs text-slate-500 dark:text-slate-400 mt-1" id="selectedFilesCount">Obsługiwany multi-select plików ZIP, GZ oraz XML (do 100 MB)</p>
                </div>
                <input type="file" name="dmarc_files[]" accept=".zip,.gz,.xml" multiple required class="hidden"
                       onchange="document.getElementById('selectedFilesCount').textContent = 'Wybrano plików: ' + this.files.length;">
            </label>

            <div class="mt-6 flex items-center justify-end gap-3">
                <button type="button" onclick="document.getElementById('uploadModal').classList.add('hidden')"
                        class="px-4 py-2.5 rounded-xl text-sm font-semibold text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer">
                    Anuluj
                </button>
                <button type="submit"
                        class="px-5 py-2.5 rounded-xl text-sm font-bold bg-blue-600 hover:bg-blue-700 text-white shadow-sm cursor-pointer">
                    Wgraj i przeanalizuj
                </button>
            </div>
        </form>
    </div>
</div>

<script>
let chartInstances = [];

function toggleDarkMode() {
    const htmlEl = document.documentElement;
    const isDark = htmlEl.classList.toggle('dark');
    localStorage.setItem('dmarc_theme', isDark ? 'dark' : 'light');
    updateChartsTheme();
}

const reportDaysMap = <?= json_encode($calendarHighlights, JSON_UNESCAPED_UNICODE) ?>;
let currentSelectedDate = <?= json_encode($activeDate) ?>;
let calViewYear = parseInt(currentSelectedDate.split('-')[0], 10) || new Date().getFullYear();
let calViewMonth = (parseInt(currentSelectedDate.split('-')[1], 10) || (new Date().getMonth() + 1)) - 1;

const monthNamesPl = [
    'Styczeń', 'Luty', 'Marzec', 'Kwiecień', 'Maj', 'Czerwiec',
    'Lipiec', 'Sierpień', 'Wrzesień', 'Październik', 'Listopad', 'Grudzień'
];

function toggleVisualCalendar() {
    const popover = document.getElementById('visualCalendarPopover');
    if (!popover) return;
    const willOpen = popover.classList.contains('hidden');
    popover.classList.toggle('hidden');
    if (willOpen) {
        renderVisualCalendar();
    }
}

function changeCalMonth(delta) {
    calViewMonth += delta;
    if (calViewMonth < 0) {
        calViewMonth = 11;
        calViewYear--;
    } else if (calViewMonth > 11) {
        calViewMonth = 0;
        calViewYear++;
    }
    renderVisualCalendar();
}

function renderVisualCalendar() {
    const titleEl = document.getElementById('calMonthYearTitle');
    const gridEl = document.getElementById('calDaysGrid');
    if (!titleEl || !gridEl) return;

    titleEl.textContent = monthNamesPl[calViewMonth] + ' ' + calViewYear;
    gridEl.innerHTML = '';

    const firstDayOfMonth = new Date(calViewYear, calViewMonth, 1);
    let startWeekday = firstDayOfMonth.getDay() - 1;
    if (startWeekday < 0) startWeekday = 6;

    const daysInMonth = new Date(calViewYear, calViewMonth + 1, 0).getDate();

    for (let i = 0; i < startWeekday; i++) {
        const emptyCell = document.createElement('div');
        gridEl.appendChild(emptyCell);
    }

    for (let day = 1; day <= daysInMonth; day++) {
        const mm = String(calViewMonth + 1).padStart(2, '0');
        const dd = String(day).padStart(2, '0');
        const dateStr = `${calViewYear}-${mm}-${dd}`;
        const reportInfo = reportDaysMap[dateStr] || null;
        const isSelected = (dateStr === currentSelectedDate);

        const btn = document.createElement('button');
        btn.type = 'button';
        btn.textContent = String(day);

        let baseClasses = 'relative h-8 w-full rounded-lg font-semibold transition flex items-center justify-center cursor-pointer ';

        if (reportInfo) {
            if (reportInfo.status === 'CRITICAL') {
                baseClasses += isSelected
                    ? 'bg-rose-600 text-white ring-2 ring-rose-400 font-extrabold '
                    : 'bg-rose-100 dark:bg-rose-950/90 text-rose-800 dark:text-rose-200 border border-rose-300 dark:border-rose-700 font-extrabold hover:bg-rose-200 dark:hover:bg-rose-900 ';
            } else {
                baseClasses += isSelected
                    ? 'bg-blue-600 text-white ring-2 ring-blue-400 font-extrabold '
                    : 'bg-blue-100 dark:bg-blue-950/90 text-blue-800 dark:text-blue-200 border border-blue-300 dark:border-blue-700 font-extrabold hover:bg-blue-200 dark:hover:bg-blue-900 ';
            }
            btn.title = `${dateStr}: ${reportInfo.count} raport(ów)`;
        } else {
            baseClasses += isSelected
                ? 'bg-slate-200 dark:bg-slate-700 text-slate-900 dark:text-white '
                : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-700/60 ';
        }

        btn.className = baseClasses;
        btn.onclick = () => selectDateFromCalendar(dateStr);
        gridEl.appendChild(btn);
    }
}

function selectDateFromCalendar(targetDate) {
    currentSelectedDate = targetDate;
    const labelEl = document.getElementById('selectedDateLabel');
    if (labelEl) labelEl.textContent = targetDate;

    renderVisualCalendar();

    const card = document.querySelector('[data-calendar-date="' + targetDate + '"]');
    const feedback = document.getElementById('dateJumpFeedback');
    feedback.classList.remove(
        'hidden',
        'bg-emerald-50', 'dark:bg-emerald-950/60', 'border-emerald-200', 'dark:border-emerald-800', 'text-emerald-800', 'dark:text-emerald-200',
        'bg-amber-50', 'dark:bg-amber-950/60', 'border-amber-200', 'dark:border-amber-800', 'text-amber-800', 'dark:text-amber-200'
    );

    if (card) {
        const list = document.getElementById('day-list-' + targetDate);
        const chevron = document.getElementById('chevron-' + targetDate);
        if (list && list.classList.contains('hidden')) {
            list.classList.remove('hidden');
            if (chevron) chevron.classList.add('rotate-90', 'text-blue-600');
        }
        card.scrollIntoView({ behavior: 'smooth', block: 'center' });
        card.classList.add('ring-2', 'ring-blue-500');

        feedback.classList.add('bg-emerald-50', 'dark:bg-emerald-950/60', 'border', 'border-emerald-200', 'dark:border-emerald-800', 'text-emerald-800', 'dark:text-emerald-200');
        feedback.textContent = 'Znaleziono raporty dla daty ' + targetDate + ' — rozwinięto listę poniżej.';
    } else {
        feedback.classList.add('bg-amber-50', 'dark:bg-amber-950/60', 'border', 'border-amber-200', 'dark:border-amber-800', 'text-amber-800', 'dark:text-amber-200');
        feedback.textContent = 'Brak raportów w bazie dla daty ' + targetDate + '.';
    }
}

function toggleDayAccordion(dateStr) {
    const list = document.getElementById('day-list-' + dateStr);
    const chevron = document.getElementById('chevron-' + dateStr);
    if (!list) return;
    list.classList.toggle('hidden');
    if (chevron) {
        chevron.classList.toggle('rotate-90');
        chevron.classList.toggle('text-blue-600');
    }
}

document.addEventListener('click', (e) => {
    const popover = document.getElementById('visualCalendarPopover');
    const trigger = document.getElementById('calendarTriggerBtn');
    if (!popover || popover.classList.contains('hidden')) return;
    if (!popover.contains(e.target) && !trigger.contains(e.target) && !e.target.closest('[title="Otwórz kalendarz raportów"]')) {
        popover.classList.add('hidden');
    }
});

<?php if ($view === 'dashboard' || $view === 'stats'): ?>
function getChartTextColor() {
    return document.documentElement.classList.contains('dark') ? '#94a3b8' : '#475569';
}
function getChartGridColor() {
    return document.documentElement.classList.contains('dark') ? 'rgba(51, 65, 85, 0.5)' : 'rgba(226, 232, 240, 0.8)';
}

function updateChartsTheme() {
    const textColor = getChartTextColor();
    const gridColor = getChartGridColor();
    chartInstances.forEach(chart => {
        if (chart.options.plugins && chart.options.plugins.legend && chart.options.plugins.legend.labels) {
            chart.options.plugins.legend.labels.color = textColor;
        }
        if (chart.options.scales) {
            Object.values(chart.options.scales).forEach(scale => {
                if (scale.ticks) scale.ticks.color = textColor;
                if (scale.grid) scale.grid.color = gridColor;
            });
        }
        chart.update();
    });
}

document.addEventListener('DOMContentLoaded', () => {
    const trendData = <?= json_encode($analytics['daily_trend'], JSON_UNESCAPED_UNICODE) ?>;
    const countriesData = <?= json_encode($analytics['countries'], JSON_UNESCAPED_UNICODE) ?>;
    const passedTotal = <?= (int) $kpi['passed_messages'] ?>;
    const failedTotal = <?= (int) $kpi['failed_messages'] ?>;
    const textColor = getChartTextColor();
    const gridColor = getChartGridColor();

    const trendCtx = document.getElementById('dailyTrendChart');
    if (trendCtx) {
        chartInstances.push(new Chart(trendCtx, {
            type: 'bar',
            data: {
                labels: trendData.map(d => d.day),
                datasets: [
                    {
                        label: 'Zgodne (PASS)',
                        data: trendData.map(d => Number(d.passed)),
                        backgroundColor: '#10b981',
                        borderRadius: 6,
                    },
                    {
                        label: 'Odrzucone / Fail',
                        data: trendData.map(d => Number(d.failed)),
                        backgroundColor: '#f43f5e',
                        borderRadius: 6,
                    }
                ]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: { legend: { position: 'top', labels: { color: textColor } } },
                scales: {
                    x: { stacked: true, grid: { display: false }, ticks: { color: textColor } },
                    y: { stacked: true, beginAtZero: true, grid: { color: gridColor }, ticks: { precision: 0, color: textColor } }
                }
            }
        }));
    }

    const doughnutCtx = document.getElementById('passFailDoughnut');
    if (doughnutCtx) {
        chartInstances.push(new Chart(doughnutCtx, {
            type: 'doughnut',
            data: {
                labels: ['Zgodne (PASS)', 'Odrzucone (FAIL)'],
                datasets: [{
                    data: (passedTotal === 0 && failedTotal === 0) ? [1, 0] : [passedTotal, failedTotal],
                    backgroundColor: (passedTotal === 0 && failedTotal === 0) ? ['#64748b', '#f43f5e'] : ['#10b981', '#f43f5e'],
                    borderWidth: 0
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                cutout: '70%',
                plugins: { legend: { position: 'bottom', labels: { color: textColor } } }
            }
        }));
    }

    const countriesCtx = document.getElementById('countriesChart');
    if (countriesCtx) {
        chartInstances.push(new Chart(countriesCtx, {
            type: 'bar',
            data: {
                labels: countriesData.map(c => c.country_name),
                datasets: [{
                    label: 'Wiadomości',
                    data: countriesData.map(c => Number(c.total_msgs)),
                    backgroundColor: '#2563eb',
                    borderRadius: 6
                }]
            },
            options: {
                indexAxis: 'y',
                responsive: true,
                maintainAspectRatio: false,
                plugins: { legend: { display: false } },
                scales: {
                    x: { beginAtZero: true, grid: { color: gridColor }, ticks: { precision: 0, color: textColor } },
                    y: { grid: { display: false }, ticks: { color: textColor } }
                }
            }
        }));
    }
});
<?php endif; ?>

let imapSyncInProgress = false;

function closeImapProgress() {
    const panel = document.getElementById('imapProgressPanel');
    if (panel) panel.classList.add('hidden');
}

async function startImapSync(mode = 'all', accountId = 0, accountLabel = '') {
    if (imapSyncInProgress) {
        return;
    }
    imapSyncInProgress = true;

    const panel = document.getElementById('imapProgressPanel');
    const spinner = document.getElementById('imapProgressSpinner');
    const titleEl = document.getElementById('imapProgressTitle');
    const percentEl = document.getElementById('imapProgressPercent');
    const barEl = document.getElementById('imapProgressBar');
    const statusEl = document.getElementById('imapProgressStatusText');
    const scannedEl = document.getElementById('imapStatScanned');
    const importedEl = document.getElementById('imapStatImported');
    const duplicatesEl = document.getElementById('imapStatDuplicates');
    const errorsEl = document.getElementById('imapProgressErrors');
    const closeBtn = document.getElementById('imapProgressCloseBtn');
    const topBtn = document.getElementById('topSyncAllBtn');
    const topIcon = document.getElementById('topSyncIcon');

    if (panel) {
        panel.classList.remove('hidden', 'border-emerald-500', 'border-rose-500');
        panel.classList.add('border-blue-500/70');
        panel.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    }
    if (spinner) spinner.classList.remove('hidden');
    if (closeBtn) closeBtn.classList.add('hidden');
    if (errorsEl) {
        errorsEl.classList.add('hidden');
        errorsEl.innerHTML = '';
    }
    if (titleEl) {
        titleEl.textContent = mode === 'single' && accountLabel
            ? `Pobieranie wiadomości z konta: ${accountLabel}...`
            : 'Pobieranie wiadomości ze skrzynek IMAP...';
    }
    if (percentEl) percentEl.textContent = '5%';
    if (barEl) {
        barEl.style.width = '5%';
        barEl.className = 'h-full bg-gradient-to-r from-blue-600 via-indigo-500 to-emerald-500 rounded-full transition-all duration-300 ease-out';
    }
    if (statusEl) statusEl.textContent = 'Inicjowanie połączenia z serwerem IMAP...';
    if (scannedEl) scannedEl.textContent = '0 / 0';
    if (importedEl) importedEl.textContent = '0';
    if (duplicatesEl) duplicatesEl.textContent = '0';
    if (topBtn) topBtn.disabled = true;
    if (topIcon) topIcon.classList.add('inline-block', 'animate-spin');

    const url = mode === 'single'
        ? `?ajax_sync=single&account_id=${encodeURIComponent(accountId)}`
        : '?ajax_sync=all';

    let finalSummary = null;

    try {
        const response = await fetch(url, {
            method: 'GET',
            headers: { 'Accept': 'application/x-ndjson' },
            cache: 'no-store'
        });

        if (!response.ok || !response.body) {
            throw new Error(`Błąd HTTP ${response.status} podczas połączenia z serwerem.`);
        }

        const reader = response.body.getReader();
        const decoder = new TextDecoder('utf-8');
        let buffer = '';

        while (true) {
            const { value, done } = await reader.read();
            if (done) break;
            buffer += decoder.decode(value, { stream: true });

            const lines = buffer.split('\n');
            buffer = lines.pop() || '';

            for (const line of lines) {
                const trimmed = line.trim();
                if (!trimmed) continue;

                let ev;
                try {
                    ev = JSON.parse(trimmed);
                } catch (e) {
                    continue;
                }

                if (ev.type === 'progress') {
                    const accIdx = Math.max(1, Number(ev.account_index || 1));
                    const accTot = Math.max(1, Number(ev.account_total || 1));
                    const cur = Number(ev.current || 0);
                    const tot = Number(ev.total || 0);

                    let withinAcc = 0.1;
                    if (ev.stage === 'connecting') withinAcc = 0.12;
                    else if (ev.stage === 'searching') withinAcc = 0.25;
                    else if (ev.stage === 'fetching') {
                        withinAcc = tot > 0 ? (0.25 + 0.75 * (cur / tot)) : 0.9;
                    } else if (ev.stage === 'account_done') {
                        withinAcc = 1.0;
                    }

                    const overallPct = Math.min(99, Math.max(5, Math.round((((accIdx - 1) + withinAcc) / accTot) * 100)));

                    if (percentEl) percentEl.textContent = `${overallPct}%`;
                    if (barEl) barEl.style.width = `${overallPct}%`;
                    if (statusEl && ev.message) statusEl.textContent = ev.message;
                    if (scannedEl) scannedEl.textContent = tot > 0 ? `${cur} / ${tot}` : `${cur}`;
                    if (importedEl) importedEl.textContent = String(ev.imported ?? 0);
                    if (duplicatesEl) duplicatesEl.textContent = String(ev.duplicates ?? 0);
                } else if (ev.type === 'done') {
                    finalSummary = ev;
                }
            }
        }

        if (buffer.trim()) {
            try {
                const lastEv = JSON.parse(buffer.trim());
                if (lastEv.type === 'done') finalSummary = lastEv;
            } catch (e) {}
        }

        if (spinner) spinner.classList.add('hidden');
        if (closeBtn) closeBtn.classList.remove('hidden');
        if (percentEl) percentEl.textContent = '100%';
        if (barEl) barEl.style.width = '100%';

        if (finalSummary) {
            if (scannedEl) scannedEl.textContent = `${finalSummary.messages_scanned ?? 0}`;
            if (importedEl) importedEl.textContent = String(finalSummary.imported ?? 0);
            if (duplicatesEl) duplicatesEl.textContent = String(finalSummary.duplicates ?? 0);
            if (statusEl) statusEl.textContent = finalSummary.message || 'Zakończono pobieranie.';

            if (finalSummary.ok) {
                if (titleEl) titleEl.textContent = '✅ Pobieranie raportów zakończone pomyślnie';
                if (panel) {
                    panel.classList.remove('border-blue-500/70');
                    panel.classList.add('border-emerald-500');
                }
                if (barEl) {
                    barEl.className = 'h-full bg-emerald-500 rounded-full transition-all duration-300';
                }
            } else {
                if (titleEl) titleEl.textContent = '⚠️ Synchronizacja zakończona z ostrzeżeniami / błędami';
                if (panel) {
                    panel.classList.remove('border-blue-500/70');
                    panel.classList.add('border-rose-500');
                }
                if (barEl) {
                    barEl.className = 'h-full bg-rose-500 rounded-full transition-all duration-300';
                }
            }

            if (Array.isArray(finalSummary.errors) && finalSummary.errors.length > 0 && errorsEl) {
                errorsEl.classList.remove('hidden');
                errorsEl.innerHTML = '<strong>Szczegóły błędów:</strong><ul class="list-disc list-inside mt-1">' +
                    finalSummary.errors.map(err => `<li>${String(err).replace(/</g, '&lt;')}</li>`).join('') +
                    '</ul>';
            }

            // Jeśli dodano nowe raporty, odśwież widok po 1.4 s, aby zaktualizować wykresy i kalendarz
            if (Number(finalSummary.imported || 0) > 0) {
                if (statusEl) {
                    statusEl.textContent += ' Odświeżanie widoku raportów...';
                }
                setTimeout(() => {
                    window.location.reload();
                }, 1400);
            }
        }
    } catch (err) {
        if (spinner) spinner.classList.add('hidden');
        if (closeBtn) closeBtn.classList.remove('hidden');
        if (titleEl) titleEl.textContent = '❌ Błąd podczas pobierania poczty';
        if (statusEl) statusEl.textContent = err.message || 'Wystąpił nieoczekiwany błąd sieci.';
        if (panel) {
            panel.classList.remove('border-blue-500/70');
            panel.classList.add('border-rose-500');
        }
        if (barEl) {
            barEl.style.width = '100%';
            barEl.className = 'h-full bg-rose-500 rounded-full';
        }
    } finally {
        imapSyncInProgress = false;
        if (topBtn) topBtn.disabled = false;
        if (topIcon) topIcon.classList.remove('animate-spin');
    }
}

function toggleMfaFields() {
    const sel = document.getElementById('mfaModeSelect');
    if (!sel) return;
    const mode = sel.value;
    const fmtWrap = document.getElementById('mfaFormatWrapper');
    const totpWrap = document.getElementById('mfaTotpSecretWrapper');
    const manualWrap = document.getElementById('mfaManualCodeWrapper');

    if (fmtWrap) fmtWrap.classList.toggle('hidden', mode === 'none');
    if (totpWrap) totpWrap.classList.toggle('hidden', mode !== 'totp_secret');
    if (manualWrap) manualWrap.classList.toggle('hidden', mode !== 'manual_24h');
}

// =====================================================================
// MODAL AUTORYZACJI WEBMAILA (CYBER_FOLKS ROUNDCUBE + 2FA)
// =====================================================================
const wmState = {
    accountId: 0,
    accountName: '',
    sessionId: '',
    hasTotp: false
};

function openWebmailAuthModal(accountId, accountName, username, password, hasTotp, webmailUrl) {
    wmState.accountId = accountId;
    wmState.accountName = accountName || 'Konto pocztowe';
    wmState.sessionId = '';
    wmState.hasTotp = Boolean(hasTotp);

    const modal = document.getElementById('webmailAuthModal');
    const subEl = document.getElementById('wmAccountSubtitle');
    const urlEl = document.getElementById('wmUrlInput');
    const userEl = document.getElementById('wmUserInput');
    const passEl = document.getElementById('wmPassInput');
    const codeEl = document.getElementById('wmCodeInput');

    if (subEl) subEl.textContent = wmState.accountName;
    if (urlEl) {
        urlEl.value = (webmailUrl || '').trim();
    }
    if (userEl) userEl.value = username || '';
    if (passEl) {
        passEl.value = password || '';
        passEl.type = 'password';
    }
    if (codeEl) codeEl.value = '';

    setWebmailAlert('', '');
    showWebmailStep(1);

    if (modal) {
        modal.classList.remove('hidden');
        modal.classList.add('flex');
    }
}

function closeWebmailAuthModal() {
    const modal = document.getElementById('webmailAuthModal');
    if (modal) {
        modal.classList.add('hidden');
        modal.classList.remove('flex');
    }
}

function toggleWmPasswordVisibility() {
    const passEl = document.getElementById('wmPassInput');
    if (!passEl) return;
    passEl.type = passEl.type === 'password' ? 'text' : 'password';
}

function showWebmailStep(step) {
    const s1 = document.getElementById('wmStep1');
    const s2 = document.getElementById('wmStep2');
    const s3 = document.getElementById('wmStep3');
    if (s1) s1.classList.toggle('hidden', step !== 1);
    if (s2) s2.classList.toggle('hidden', step !== 2);
    if (s3) s3.classList.toggle('hidden', step !== 3);
}

function setWebmailAlert(type, msg) {
    const box = document.getElementById('wmAlertBox');
    if (!box) return;
    if (!msg) {
        box.classList.add('hidden');
        box.textContent = '';
        return;
    }
    box.classList.remove('hidden', 'bg-rose-50', 'border-rose-200', 'text-rose-700', 'dark:bg-rose-950/60', 'dark:border-rose-800', 'dark:text-rose-300', 'bg-emerald-50', 'border-emerald-200', 'text-emerald-700', 'dark:bg-emerald-950/60', 'dark:border-emerald-800', 'dark:text-emerald-300');
    if (type === 'error') {
        box.classList.add('bg-rose-50', 'border-rose-200', 'text-rose-700', 'dark:bg-rose-950/60', 'dark:border-rose-800', 'dark:text-rose-300');
    } else {
        box.classList.add('bg-emerald-50', 'border-emerald-200', 'text-emerald-700', 'dark:bg-emerald-950/60', 'dark:border-emerald-800', 'dark:text-emerald-300');
    }
    box.textContent = msg;
}

function markWebmailButtonsAuthorized(accountId) {
    const redClasses = ['bg-rose-600', 'hover:bg-rose-700', 'text-white', 'border-rose-600', 'shadow-sm'];
    const greenClasses = ['bg-emerald-50', 'dark:bg-emerald-950/50', 'hover:bg-emerald-100', 'dark:hover:bg-emerald-900/60', 'text-emerald-700', 'dark:text-emerald-300', 'border-emerald-300', 'dark:border-emerald-700'];
    document.querySelectorAll(`[data-wm-account-btn="${accountId}"]`).forEach(btn => {
        btn.classList.remove(...redClasses);
        btn.classList.add(...greenClasses);
        btn.title = 'Webmail 2FA autoryzowany (<24h dla bieżącego IP)';
    });
}

async function parseJsonSafe(res) {
    const raw = await res.text();
    try {
        return JSON.parse(raw);
    } catch (_) {
        const clean = raw.replace(/<[^>]*>/g, ' ').replace(/\s+/g, ' ').trim();
        throw new Error(clean ? 'Nieprawidłowa odpowiedź serwera: ' + clean.slice(0, 220) : 'Pusta odpowiedź serwera.');
    }
}

async function submitWebmailStep1(e) {
    if (e) e.preventDefault();
    const btn = document.getElementById('wmStep1Btn');
    const urlEl = document.getElementById('wmUrlInput');
    const userEl = document.getElementById('wmUserInput');
    const passEl = document.getElementById('wmPassInput');

    setWebmailAlert('', '');
    if (btn) {
        btn.disabled = true;
        btn.textContent = '⏳ Logowanie do Webmaila...';
    }

    try {
        const res = await fetch('?ajax_webmail_auth=step1', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                account_id: wmState.accountId,
                webmail_url: urlEl ? urlEl.value.trim() : '',
                username: userEl ? userEl.value : '',
                password: passEl ? passEl.value : ''
            })
        });
        const data = await parseJsonSafe(res);

        if (data.status === 'authenticated') {
            markWebmailButtonsAuthorized(wmState.accountId);
            setWebmailAlert('success', data.message || 'Zalogowano pomyślnie!');
            showWebmailStep(3);
        } else if (data.status === 'needs_2fa') {
            wmState.sessionId = data.session_id || '';
            wmState.hasTotp = Boolean(data.has_totp_secret);
            const codeEl = document.getElementById('wmCodeInput');
            const totpHintEl = document.getElementById('wmTotpHint');
            const refreshBtn = document.getElementById('wmRefreshTotpBtn');

            if (codeEl) {
                codeEl.value = data.generated_code || '';
                codeEl.focus();
            }
            if (totpHintEl) {
                if (data.generated_code) {
                    totpHintEl.textContent = `Kod wygenerowany automatycznie z klucza TOTP (ważny jeszcze ok. ${data.remaining_seconds || 30} s).`;
                    totpHintEl.classList.remove('hidden');
                } else {
                    totpHintEl.classList.add('hidden');
                }
            }
            if (refreshBtn) {
                refreshBtn.classList.toggle('hidden', !wmState.hasTotp);
            }
            showWebmailStep(2);
        } else {
            setWebmailAlert('error', data.message || 'Nie udało się zalogować do Webmaila.');
        }
    } catch (err) {
        setWebmailAlert('error', err.message || 'Błąd sieci podczas łączenia z Webmailem.');
    } finally {
        if (btn) {
            btn.disabled = false;
            btn.textContent = '🔐 Zaloguj do Webmaila';
        }
    }
}

async function submitWebmailStep2(e) {
    if (e) e.preventDefault();
    const btn = document.getElementById('wmStep2Btn');
    const codeEl = document.getElementById('wmCodeInput');

    setWebmailAlert('', '');
    if (btn) {
        btn.disabled = true;
        btn.textContent = '⏳ Weryfikacja kodu 2FA...';
    }

    try {
        const res = await fetch('?ajax_webmail_auth=step2', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                account_id: wmState.accountId,
                session_id: wmState.sessionId,
                code: codeEl ? codeEl.value : ''
            })
        });
        const data = await parseJsonSafe(res);

        if (data.status === 'authenticated') {
            markWebmailButtonsAuthorized(wmState.accountId);
            setWebmailAlert('success', data.message || 'Zalogowano pomyślnie przez 2FA!');
            showWebmailStep(3);
        } else {
            setWebmailAlert('error', data.message || 'Kod 2FA został odrzucony.');
            if (!data.can_retry_2fa) {
                showWebmailStep(1);
            }
        }
    } catch (err) {
        setWebmailAlert('error', err.message || 'Błąd sieci podczas weryfikacji 2FA.');
    } finally {
        if (btn) {
            btn.disabled = false;
            btn.textContent = '✅ Zaloguj (Zatwierdź kod 2FA)';
        }
    }
}

async function refreshWebmailTotp() {
    const codeEl = document.getElementById('wmCodeInput');
    const totpHintEl = document.getElementById('wmTotpHint');
    try {
        const res = await fetch('?ajax_webmail_auth=refresh_totp', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ account_id: wmState.accountId })
        });
        const data = await parseJsonSafe(res);
        if (data.ok && codeEl) {
            codeEl.value = data.code || '';
            if (totpHintEl) {
                totpHintEl.textContent = `Odświeżono kod TOTP (ważny jeszcze ok. ${data.remaining_seconds || 30} s).`;
                totpHintEl.classList.remove('hidden');
            }
        } else {
            setWebmailAlert('error', data.message || 'Nie udało się wygenerować kodu.');
        }
    } catch (err) {
        setWebmailAlert('error', err.message || 'Błąd odświeżania kodu TOTP.');
    }
}

function syncAfterWebmailAuth() {
    const accId = wmState.accountId;
    const accName = wmState.accountName;
    closeWebmailAuthModal();
    if (typeof startImapSync === 'function' && accId > 0) {
        startImapSync('single', accId, accName);
    }
}

</script>

<!-- MODAL LOGOWANIA WEBMAIL (CYBER_FOLKS 2FA -> AUTORYZACJA IP 24H) -->
<div id="webmailAuthModal" class="fixed inset-0 z-50 hidden items-center justify-center bg-slate-900/70 backdrop-blur-xs p-4">
    <div class="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-2xl shadow-2xl w-full max-w-md overflow-hidden">
        <div class="px-6 py-4 bg-slate-50 dark:bg-slate-800/80 border-b border-slate-200 dark:border-slate-700 flex items-center justify-between">
            <div>
                <h3 class="text-sm font-extrabold text-slate-900 dark:text-white flex items-center gap-2">
                    <span>🌐 Autoryzacja Webmail 2FA (cyber_Folks)</span>
                </h3>
                <p id="wmAccountSubtitle" class="text-xs text-slate-500 dark:text-slate-400 mt-0.5"></p>
            </div>
            <button type="button" onclick="closeWebmailAuthModal()" class="text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 text-lg font-bold px-2 cursor-pointer">✕</button>
        </div>

        <div class="p-6 space-y-4">
            <div id="wmAlertBox" class="hidden px-3.5 py-2.5 rounded-xl border text-xs font-semibold"></div>

            <!-- KROK 1: LOGIN I HASŁO -->
            <form id="wmStep1" onsubmit="submitWebmailStep1(event)" class="space-y-3.5">
                <div>
                    <label class="block text-[11px] font-bold text-slate-600 dark:text-slate-300 mb-1">Adres Webmaila (Roundcube)</label>
                    <input type="url" id="wmUrlInput" value="" placeholder="https://webmail.twojadomena.pl" required
                           class="w-full px-3 py-2 text-xs bg-white dark:bg-slate-800 border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-white rounded-xl focus:ring-2 focus:ring-emerald-500 focus:outline-none">
                </div>
                <div>
                    <label class="block text-[11px] font-bold text-slate-600 dark:text-slate-300 mb-1">Adres e-mail (Login)</label>
                    <input type="text" id="wmUserInput" required
                           class="w-full px-3 py-2 text-xs bg-white dark:bg-slate-800 border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-white rounded-xl focus:ring-2 focus:ring-emerald-500 focus:outline-none">
                </div>
                <div>
                    <label class="block text-[11px] font-bold text-slate-600 dark:text-slate-300 mb-1">Hasło do skrzynki</label>
                    <div class="flex gap-2">
                        <input type="password" id="wmPassInput" required
                               class="w-full px-3 py-2 text-xs bg-white dark:bg-slate-800 border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-white rounded-xl focus:ring-2 focus:ring-emerald-500 focus:outline-none">
                        <button type="button" onclick="toggleWmPasswordVisibility()" title="Pokaż / ukryj hasło"
                                class="px-3 py-2 rounded-xl bg-slate-100 dark:bg-slate-800 border border-slate-300 dark:border-slate-700 text-xs text-slate-600 dark:text-slate-300 cursor-pointer">
                            👁️
                        </button>
                    </div>
                </div>
                <p class="text-[11px] text-slate-500 dark:text-slate-400 leading-relaxed">
                    Logowanie odbywa się bezpośrednio z serwera DMARC Vision, co odblokowuje jego adres IP dla IMAP na 24h.
                </p>
                <div class="flex justify-end gap-2 pt-2">
                    <button type="button" onclick="closeWebmailAuthModal()" class="px-4 py-2 rounded-xl text-xs font-bold text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer">Anuluj</button>
                    <button type="submit" id="wmStep1Btn" class="px-4 py-2 rounded-xl bg-emerald-600 hover:bg-emerald-700 text-white text-xs font-bold transition cursor-pointer">
                        🔐 Zaloguj do Webmaila
                    </button>
                </div>
            </form>

            <!-- KROK 2: KOD 2FA -->
            <form id="wmStep2" onsubmit="submitWebmailStep2(event)" class="hidden space-y-3.5">
                <div>
                    <div class="flex items-center justify-between mb-1">
                        <label class="block text-[11px] font-bold text-slate-600 dark:text-slate-300">Jednorazowy kod 2FA (6 cyfr)</label>
                        <button type="button" id="wmRefreshTotpBtn" onclick="refreshWebmailTotp()"
                                class="hidden text-[11px] font-bold text-blue-600 dark:text-blue-400 hover:underline cursor-pointer">
                            ↻ Wygeneruj nowy kod TOTP
                        </button>
                    </div>
                    <input type="text" id="wmCodeInput" inputmode="numeric" maxlength="12" placeholder="np. 123456" required
                           class="w-full px-3 py-2.5 text-base font-mono font-extrabold tracking-widest text-center bg-white dark:bg-slate-800 border border-emerald-400 dark:border-emerald-600 text-slate-900 dark:text-white rounded-xl focus:ring-2 focus:ring-emerald-500 focus:outline-none">
                    <p id="wmTotpHint" class="hidden text-[11px] text-emerald-600 dark:text-emerald-400 mt-1.5 font-semibold"></p>
                </div>
                <div class="flex justify-between items-center pt-2">
                    <button type="button" onclick="showWebmailStep(1)" class="px-3 py-2 rounded-xl text-xs font-bold text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer">← Wróć</button>
                    <button type="submit" id="wmStep2Btn" class="px-4 py-2 rounded-xl bg-emerald-600 hover:bg-emerald-700 text-white text-xs font-bold transition cursor-pointer">
                        ✅ Zaloguj (Zatwierdź kod 2FA)
                    </button>
                </div>
            </form>

            <!-- KROK 3: SUKCES -->
            <div id="wmStep3" class="hidden space-y-4">
                <p class="text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
                    Sesja Webmaila została potwierdzona. Możesz teraz pobrać raporty DMARC przez IMAP — pamiętaj tylko, aby w edycji konta ustawić tryb MFA na <strong>Brak (lub dedykowane Hasło Aplikacji)</strong>.
                </p>
                <div class="flex justify-end gap-2">
                    <button type="button" onclick="closeWebmailAuthModal()" class="px-4 py-2 rounded-xl text-xs font-bold text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer">Zamknij</button>
                    <button type="button" onclick="syncAfterWebmailAuth()" class="px-4 py-2 rounded-xl bg-blue-600 hover:bg-blue-700 text-white text-xs font-bold transition cursor-pointer">
                        📥 Pobierz raporty teraz
                    </button>
                </div>
            </div>
        </div>
    </div>
</div>

</body>
</html>
