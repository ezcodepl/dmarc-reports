<?php

declare(strict_types=1);

namespace App;

use PDO;
use RuntimeException;

/**
 * Serwis obsługujący wysyłkę powiadomień e-mail (SMTP SSL/TLS/STARTTLS)
 * z szablonem HTML dla rzeczywistych raportów DMARC zapisanych w bazie danych.
 */
class NotificationService
{
    public function __construct(
        private readonly PDO $pdo
    ) {
    }

    /**
     * Pobiera bieżącą konfigurację SMTP z tabeli app_settings.
     *
     * @return array<string, string>
     */
    public function getSettings(): array
    {
        $stmt = $this->pdo->query('SELECT setting_key, setting_value FROM app_settings');
        $rows = $stmt ? $stmt->fetchAll(PDO::FETCH_KEY_PAIR) : [];

        return [
            'smtp_enabled'    => (string) ($rows['smtp_enabled'] ?? '0'),
            'smtp_host'       => (string) ($rows['smtp_host'] ?? ''),
            'smtp_port'       => (string) ($rows['smtp_port'] ?? '465'),
            'smtp_encryption' => (string) ($rows['smtp_encryption'] ?? 'ssl'),
            'smtp_username'   => (string) ($rows['smtp_username'] ?? ''),
            'smtp_password'   => (string) ($rows['smtp_password'] ?? ''),
            'smtp_from_email' => (string) ($rows['smtp_from_email'] ?? ''),
            'smtp_from_name'  => (string) ($rows['smtp_from_name'] ?? 'DMARC Vision'),
            'smtp_to_email'   => (string) ($rows['smtp_to_email'] ?? ''),
            'notify_mode'     => (string) ($rows['notify_mode'] ?? 'failures_only'),
        ];
    }

    /**
     * Wysyła powiadomienie HTML o zaimportowanym raporcie DMARC.
     * Jeśli przekazano ID raportu w $reportSummary['id'] lub $reportSummary['report_db_id'],
     * a tablica $records jest pusta, serwis automatycznie wczytuje rzeczywiste rekordy
     * z bazy danych (tabele `reports` oraz `report_records`).
     *
     * @param array<string, mixed> $reportSummary Dane nagłówkowe raportu z parsera lub bazy
     * @param array<int, array<string, mixed>> $records Rekordy szczegółowe z raportu
     */
    public function notifyNewReport(array $reportSummary, array $records = []): bool
    {
        $cfg = $this->getSettings();
        if (($cfg['smtp_enabled'] ?? '0') !== '1') {
            return false;
        }

        // Uzupełnienie rzeczywistych danych z bazy SQLite, jeśli podano wewnętrzne ID rekordu raportu
        $dbReportId = (int) ($reportSummary['id'] ?? $reportSummary['report_db_id'] ?? 0);
        if ($dbReportId > 0) {
            $dbData = $this->fetchReportWithRecordsFromDb($dbReportId);
            if ($dbData !== null) {
                $reportSummary = array_merge($dbData['summary'], $reportSummary);
                if (empty($records)) {
                    $records = $dbData['records'];
                }
            }
        } elseif (empty($records) && !empty($reportSummary['report_id'])) {
            $dbData = $this->fetchReportByExternalIdFromDb((string) $reportSummary['report_id']);
            if ($dbData !== null) {
                $reportSummary = array_merge($dbData['summary'], $reportSummary);
                $records = $dbData['records'];
            }
        }

        $totalMsgs  = (int) ($reportSummary['total_messages'] ?? 0);
        $passedMsgs = (int) ($reportSummary['passed_messages'] ?? 0);
        $failedMsgs = (int) ($reportSummary['failed_messages'] ?? 0);

        // Gdy liczniki nie zostały przekazane wprost, wylicz je z rzeczywistych rekordów
        if ($totalMsgs === 0 && !empty($records)) {
            foreach ($records as $rec) {
                $cnt = max(1, (int) ($rec['count'] ?? $rec['messages'] ?? 1));
                $spfOk  = strtolower((string) ($rec['spf_result'] ?? $rec['spf'] ?? '')) === 'pass';
                $dkimOk = strtolower((string) ($rec['dkim_result'] ?? $rec['dkim'] ?? '')) === 'pass';
                $totalMsgs += $cnt;
                if ($spfOk || $dkimOk) {
                    $passedMsgs += $cnt;
                } else {
                    $failedMsgs += $cnt;
                }
            }
        }

        $hasFailure = $failedMsgs > 0;

        // Sprawdzenie trybu powiadomień ustawionego w aplikacji
        if (($cfg['notify_mode'] ?? 'failures_only') === 'failures_only' && !$hasFailure) {
            return false;
        }

        $domain   = trim((string) ($reportSummary['domain'] ?? ''));
        $orgName  = trim((string) ($reportSummary['org_name'] ?? ''));
        $reportId = trim((string) ($reportSummary['report_id'] ?? ''));
        $dateStr  = trim((string) ($reportSummary['report_date'] ?? ''));
        $dateFrom = trim((string) ($reportSummary['date_begin_utc'] ?? $reportSummary['begin_date'] ?? ''));
        $dateTo   = trim((string) ($reportSummary['date_end_utc'] ?? $reportSummary['end_date'] ?? ''));
        $policy   = $this->formatPolicySummary($reportSummary);

        if ($dateStr === '' && $dateFrom !== '') {
            $dateStr = substr($dateFrom, 0, 10);
        }

        $subjectPrefix = $hasFailure ? '🚨 [DMARC Vision] ALARM KRYTYCZNY' : '✅ [DMARC Vision] Raport OK';
        $subject = sprintf(
            '%s — %s (%s)',
            $subjectPrefix,
            $domain !== '' ? $domain : 'Raport DMARC',
            $orgName !== '' ? $orgName : 'Dostawca raportujący'
        );

        $htmlBody = $this->renderReportHtmlTemplate([
            'has_failure'     => $hasFailure,
            'domain'          => $domain,
            'org_name'        => $orgName,
            'report_id'       => $reportId,
            'date_str'        => $dateStr,
            'date_from'       => $dateFrom,
            'date_to'         => $dateTo,
            'policy'          => $policy,
            'total_messages'  => $totalMsgs,
            'passed_messages' => $passedMsgs,
            'failed_messages' => $failedMsgs,
        ], $records);

        return $this->sendSmtpMail($cfg, $subject, $htmlBody);
    }

    /**
     * Wysyła wiadomość testową z poziomu panelu Ustawienia w formacie HTML,
     * wykorzystując ostatni rzeczywisty raport z bazy SQLite (jeśli istnieje)
     * lub rzeczywiste parametry skonfigurowanego serwera SMTP.
     *
     * @param array<string, string> $overrideCfg
     */
    public function sendTestMail(array $overrideCfg = []): bool
    {
        $cfg = array_merge($this->getSettings(), $overrideCfg);

        $latestReport = $this->fetchLatestReportFromDb();
        if ($latestReport !== null) {
            $summary = $latestReport['summary'];
            $records = $latestReport['records'];
            $domain  = (string) ($summary['domain'] ?? '');
            $orgName = (string) ($summary['org_name'] ?? '');
            $subject = sprintf('🛡️ [DMARC Vision] Test powiadomień HTML — %s (%s)', $domain, $orgName);

            $htmlBody = $this->renderReportHtmlTemplate([
                'has_failure'     => ((int) ($summary['failed_messages'] ?? 0)) > 0,
                'domain'          => $domain,
                'org_name'        => $orgName,
                'report_id'       => (string) ($summary['report_id'] ?? ''),
                'date_str'        => (string) ($summary['report_date'] ?? ''),
                'date_from'       => (string) ($summary['date_begin_utc'] ?? ''),
                'date_to'         => (string) ($summary['date_end_utc'] ?? ''),
                'policy'          => $this->formatPolicySummary($summary),
                'total_messages'  => (int) ($summary['total_messages'] ?? 0),
                'passed_messages' => (int) ($summary['passed_messages'] ?? 0),
                'failed_messages' => (int) ($summary['failed_messages'] ?? 0),
            ], $records);

            return $this->sendSmtpMail($cfg, $subject, $htmlBody);
        }

        // Gdy w bazie SQLite nie ma jeszcze żadnego zaimportowanego raportu,
        // wysyła rzeczywiste potwierdzenie weryfikacji połączenia z serwerem SMTP.
        $hostSafe = htmlspecialchars((string) ($cfg['smtp_host'] ?? ''), ENT_QUOTES, 'UTF-8');
        $portSafe = htmlspecialchars((string) ($cfg['smtp_port'] ?? ''), ENT_QUOTES, 'UTF-8');
        $encSafe  = htmlspecialchars(strtoupper((string) ($cfg['smtp_encryption'] ?? '')), ENT_QUOTES, 'UTF-8');
        $fromSafe = htmlspecialchars((string) ($cfg['smtp_from_email'] ?? ''), ENT_QUOTES, 'UTF-8');
        $toSafe   = htmlspecialchars((string) ($cfg['smtp_to_email'] ?? ''), ENT_QUOTES, 'UTF-8');
        $nowUtc   = gmdate('Y-m-d H:i:s') . ' UTC';

        $subject = '🛡️ [DMARC Vision] Weryfikacja połączenia SMTP HTML';
        $htmlBody = <<<HTML
<!DOCTYPE html>
<html lang="pl">
<head>
    <meta charset="UTF-8">
    <title>DMARC Vision — Weryfikacja SMTP</title>
</head>
<body style="margin: 0; padding: 24px 12px; background-color: #f1f5f9; font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; color: #1e293b;">
    <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="max-width: 640px; margin: 0 auto; background-color: #ffffff; border-radius: 14px; overflow: hidden; border: 1px solid #e2e8f0;">
        <tr>
            <td style="background-color: #0f172a; padding: 22px 26px; border-bottom: 4px solid #16a34a;">
                <span style="font-size: 19px; font-weight: 800; color: #ffffff;">🛡️ DMARC Vision</span>
                <div style="font-size: 12px; color: #94a3b8; margin-top: 4px;">Moduł powiadomień e-mail SMTP</div>
            </td>
        </tr>
        <tr>
            <td style="padding: 24px 26px;">
                <div style="background-color: #f0fdf4; border: 1px solid #bbf7d0; border-left: 4px solid #16a34a; border-radius: 8px; padding: 14px 16px; margin-bottom: 18px;">
                    <div style="font-size: 15px; font-weight: 700; color: #166534;">Połączenie SMTP działa poprawnie</div>
                    <div style="font-size: 13px; color: #14532d; margin-top: 4px;">Baza raportów DMARC jest obecnie pusta — kolejne powiadomienia będą automatycznie zawierać pełną tabelę rekordów z zaimportowanych plików XML.</div>
                </div>
                <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="border: 1px solid #e2e8f0; border-radius: 10px; font-size: 13px;">
                    <tr>
                        <td style="padding: 10px 14px; background-color: #f8fafc; color: #64748b; font-weight: 600; border-bottom: 1px solid #e2e8f0;">Serwer SMTP</td>
                        <td style="padding: 10px 14px; font-family: monospace; color: #0f172a; border-bottom: 1px solid #e2e8f0;">{$hostSafe}:{$portSafe} ({$encSafe})</td>
                    </tr>
                    <tr>
                        <td style="padding: 10px 14px; background-color: #f8fafc; color: #64748b; font-weight: 600; border-bottom: 1px solid #e2e8f0;">Nadawca / Odbiorca</td>
                        <td style="padding: 10px 14px; color: #0f172a; border-bottom: 1px solid #e2e8f0;">{$fromSafe} → {$toSafe}</td>
                    </tr>
                    <tr>
                        <td style="padding: 10px 14px; background-color: #f8fafc; color: #64748b; font-weight: 600;">Czas wysłania</td>
                        <td style="padding: 10px 14px; color: #334155;">{$nowUtc}</td>
                    </tr>
                </table>
            </td>
        </tr>
    </table>
</body>
</html>
HTML;

        return $this->sendSmtpMail($cfg, $subject, $htmlBody);
    }

    /**
     * Pobiera z SQLite ostatni rzeczywisty raport wraz z jego rekordami.
     *
     * @return array{summary: array<string, mixed>, records: array<int, array<string, mixed>>}|null
     */
    private function fetchLatestReportFromDb(): ?array
    {
        if (!$this->tableExists('reports')) {
            return null;
        }

        $stmt = $this->pdo->query('SELECT * FROM reports ORDER BY id DESC LIMIT 1');
        $row = $stmt ? $stmt->fetch(PDO::FETCH_ASSOC) : false;
        if (!is_array($row) || empty($row['id'])) {
            return null;
        }

        return $this->fetchReportWithRecordsFromDb((int) $row['id']);
    }

    /**
     * Pobiera rzeczywisty raport i powiązane rekordy na podstawie wewnętrznego ID z tabeli `reports`.
     *
     * @return array{summary: array<string, mixed>, records: array<int, array<string, mixed>>}|null
     */
    private function fetchReportWithRecordsFromDb(int $id): ?array
    {
        if (!$this->tableExists('reports')) {
            return null;
        }

        $stmt = $this->pdo->prepare('SELECT * FROM reports WHERE id = :id LIMIT 1');
        $stmt->execute([':id' => $id]);
        $report = $stmt->fetch(PDO::FETCH_ASSOC);
        if (!is_array($report)) {
            return null;
        }

        $records = [];
        if ($this->tableExists('report_records')) {
            $recStmt = $this->pdo->prepare('SELECT * FROM report_records WHERE report_id = :rid ORDER BY id ASC');
            $recStmt->execute([':rid' => $id]);
            $records = $recStmt->fetchAll(PDO::FETCH_ASSOC) ?: [];
        }

        return [
            'summary' => $this->normalizeReportRow($report),
            'records' => $records,
        ];
    }

    /**
     * Pobiera rzeczywisty raport i powiązane rekordy na podstawie zewnętrznego `report_id` z XML.
     *
     * @return array{summary: array<string, mixed>, records: array<int, array<string, mixed>>}|null
     */
    private function fetchReportByExternalIdFromDb(string $externalReportId): ?array
    {
        if (!$this->tableExists('reports')) {
            return null;
        }

        $stmt = $this->pdo->prepare('SELECT * FROM reports WHERE report_id = :rid ORDER BY id DESC LIMIT 1');
        $stmt->execute([':rid' => $externalReportId]);
        $report = $stmt->fetch(PDO::FETCH_ASSOC);
        if (!is_array($report) || empty($report['id'])) {
            return null;
        }

        return $this->fetchReportWithRecordsFromDb((int) $report['id']);
    }

    /**
     * Normalizuje nazwy kolumn tabeli `reports` niezależnie od wariantu schematu SQLite.
     *
     * @param array<string, mixed> $row
     * @return array<string, mixed>
     */
    private function normalizeReportRow(array $row): array
    {
        $beginTs = $row['date_begin'] ?? $row['begin_ts'] ?? null;
        $endTs   = $row['date_end'] ?? $row['end_ts'] ?? null;

        $beginUtc = is_numeric($beginTs)
            ? gmdate('Y-m-d H:i', (int) $beginTs)
            : (string) ($row['date_begin_utc'] ?? $beginTs ?? '');

        $endUtc = is_numeric($endTs)
            ? gmdate('Y-m-d H:i', (int) $endTs)
            : (string) ($row['date_end_utc'] ?? $endTs ?? '');

        $reportDate = (string) ($row['report_date'] ?? '');
        if ($reportDate === '' && $beginUtc !== '') {
            $reportDate = substr($beginUtc, 0, 10);
        }

        return array_merge($row, [
            'domain'          => (string) ($row['domain'] ?? $row['policy_domain'] ?? ''),
            'org_name'        => (string) ($row['org_name'] ?? $row['reporter'] ?? ''),
            'report_id'       => (string) ($row['report_id'] ?? ''),
            'report_date'     => $reportDate,
            'date_begin_utc'  => $beginUtc,
            'date_end_utc'    => $endUtc,
            'total_messages'  => (int) ($row['total_messages'] ?? $row['total_count'] ?? 0),
            'passed_messages' => (int) ($row['passed_messages'] ?? $row['pass_count'] ?? 0),
            'failed_messages' => (int) ($row['failed_messages'] ?? $row['fail_count'] ?? 0),
        ]);
    }

    /**
     * Buduje czytelny opis polityki DNS z rzeczywistych pól raportu.
     *
     * @param array<string, mixed> $summary
     */
    private function formatPolicySummary(array $summary): string
    {
        if (!empty($summary['policy_summary'])) {
            return (string) $summary['policy_summary'];
        }

        $p   = trim((string) ($summary['policy_p'] ?? $summary['p'] ?? ''));
        $sp  = trim((string) ($summary['policy_sp'] ?? $summary['sp'] ?? ''));
        $pct = trim((string) ($summary['policy_pct'] ?? $summary['pct'] ?? ''));

        $parts = [];
        if ($p !== '') {
            $parts[] = 'p=' . $p;
        }
        if ($sp !== '') {
            $parts[] = 'sp=' . $sp;
        }
        if ($pct !== '') {
            $parts[] = 'pct=' . $pct . (str_ends_with($pct, '%') ? '' : '%');
        }

        return !empty($parts) ? implode(', ', $parts) : 'brak danych';
    }

    private function tableExists(string $tableName): bool
    {
        $stmt = $this->pdo->prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = :name LIMIT 1");
        $stmt->execute([':name' => $tableName]);
        return (bool) $stmt->fetchColumn();
    }

    /**
     * Renderuje szablon HTML powiadomienia e-mail na podstawie rzeczywistych danych raportu.
     *
     * @param array<string, mixed> $meta
     * @param array<int, array<string, mixed>> $records
     */
    private function renderReportHtmlTemplate(array $meta, array $records): string
    {
        $hasFailure = (bool) ($meta['has_failure'] ?? false);
        $domain     = htmlspecialchars((string) ($meta['domain'] ?? ''), ENT_QUOTES, 'UTF-8');
        $orgName    = htmlspecialchars((string) ($meta['org_name'] ?? ''), ENT_QUOTES, 'UTF-8');
        $reportId   = htmlspecialchars((string) ($meta['report_id'] ?? ''), ENT_QUOTES, 'UTF-8');
        $dateStr    = htmlspecialchars((string) ($meta['date_str'] ?? ''), ENT_QUOTES, 'UTF-8');
        $dateFrom   = htmlspecialchars((string) ($meta['date_from'] ?? ''), ENT_QUOTES, 'UTF-8');
        $dateTo     = htmlspecialchars((string) ($meta['date_to'] ?? ''), ENT_QUOTES, 'UTF-8');
        $policy     = htmlspecialchars((string) ($meta['policy'] ?? ''), ENT_QUOTES, 'UTF-8');

        $total  = (int) ($meta['total_messages'] ?? 0);
        $passed = (int) ($meta['passed_messages'] ?? 0);
        $failed = (int) ($meta['failed_messages'] ?? 0);

        $passPct = $total > 0 ? number_format(($passed / $total) * 100, 1, '.', '') : '0.0';
        $failPct = $total > 0 ? number_format(($failed / $total) * 100, 1, '.', '') : '0.0';

        $totalFormatted  = number_format($total, 0, ',', ' ');
        $passedFormatted = number_format($passed, 0, ',', ' ');
        $failedFormatted = number_format($failed, 0, ',', ' ');

        $accentColor      = $hasFailure ? '#dc2626' : '#16a34a';
        $badgeText        = $hasFailure ? '🚨 ALARM KRYTYCZNY' : '✅ RAPORT ZGODNY';
        $bannerBg         = $hasFailure ? '#fef2f2' : '#f0fdf4';
        $bannerBorder     = $hasFailure ? '#fecaca' : '#bbf7d0';
        $bannerTitleColor = $hasFailure ? '#991b1b' : '#166534';
        $bannerTextColor  = $hasFailure ? '#7f1d1d' : '#14532d';

        $bannerHeadline = $hasFailure
            ? 'Wykryto problem w nowym raporcie DMARC zaimportowanym do systemu DMARC Vision'
            : 'Nowy raport DMARC został zaimportowany — wszystkie wiadomości są zgodne';

        $bannerSubline = $hasFailure
            ? "Zidentyfikowano <strong>{$failedFormatted} niezgodnych wiadomości</strong> z <strong>nieautoryzowanych źródeł (FAIL)</strong> dla domeny <strong>{$domain}</strong>."
            : "Wszystkie <strong>{$totalFormatted} wiadomości</strong> dla domeny <strong>{$domain}</strong> przeszły weryfikację DMARC.";

        // Agregacja najaktywniejszych problematycznych adresów IP z rzeczywistych rekordów
        $ipCounts  = [];
        $ipDetails = [];

        foreach ($records as $rec) {
            $spf       = strtolower((string) ($rec['spf_result'] ?? $rec['spf'] ?? 'fail'));
            $dkim      = strtolower((string) ($rec['dkim_result'] ?? $rec['dkim'] ?? 'fail'));
            $isRecFail = ($spf !== 'pass' && $dkim !== 'pass');

            if ($isRecFail) {
                $ip  = (string) ($rec['source_ip'] ?? $rec['ip'] ?? '0.0.0.0');
                $cnt = max(1, (int) ($rec['count'] ?? $rec['messages'] ?? 1));
                $ipCounts[$ip] = ($ipCounts[$ip] ?? 0) + $cnt;
                if (!isset($ipDetails[$ip])) {
                    $ipDetails[$ip] = [
                        'country' => (string) ($rec['country'] ?? $rec['country_name'] ?? ''),
                        'ptr'     => (string) ($rec['ptr'] ?? $rec['hostname'] ?? $rec['reverse_dns'] ?? ''),
                    ];
                }
            }
        }

        arsort($ipCounts);
        $topIpsHtml = '';
        if (count($ipCounts) > 1) {
            $topSlice  = array_slice($ipCounts, 0, 5, true);
            $itemsHtml = '';
            foreach ($topSlice as $ip => $cnt) {
                $safeIp   = htmlspecialchars($ip, ENT_QUOTES, 'UTF-8');
                $metaInfo = array_filter([
                    $ipDetails[$ip]['country'],
                    $ipDetails[$ip]['ptr'],
                ], static fn(string $v): bool => trim($v) !== '');
                $metaSuffix = !empty($metaInfo)
                    ? ' (' . htmlspecialchars(implode(' — ', $metaInfo), ENT_QUOTES, 'UTF-8') . ')'
                    : '';
                $itemsHtml .= "• <strong style=\"font-family: monospace;\">{$safeIp}</strong>{$metaSuffix}: <strong>{$cnt} szt.</strong><br>";
            }
            $remainingIps = count($ipCounts) - count($topSlice);
            if ($remainingIps > 0) {
                $itemsHtml .= "• <span style=\"color: #92400e;\">+ {$remainingIps} innych źródeł z błędem weryfikacji w poniższej tabeli.</span>";
            }

            $topIpsHtml = <<<HTML
            <tr>
                <td style="padding: 0 28px 22px 28px;">
                    <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="background-color: #fffbeb; border: 1px solid #fde68a; border-radius: 10px; padding: 14px 16px; font-size: 12px;">
                        <tr>
                            <td>
                                <div style="font-weight: 700; color: #92400e; text-transform: uppercase; letter-spacing: 0.4px; margin-bottom: 6px;">
                                    📊 Najaktywniejsze nieautoryzowane adresy IP w tym raporcie
                                </div>
                                <div style="color: #78350f; line-height: 1.6;">
                                    {$itemsHtml}
                                </div>
                            </td>
                        </tr>
                    </table>
                </td>
            </tr>
            HTML;
        }

        // Generowanie wierszy tabeli na podstawie rzeczywistych rekordów
        $rowsHtml = '';
        foreach ($records as $index => $rec) {
            $rawIp   = (string) ($rec['source_ip'] ?? $rec['ip'] ?? '-');
            $rawCtry = trim((string) ($rec['country'] ?? $rec['country_name'] ?? ''));
            $rawPtr  = trim((string) ($rec['ptr'] ?? $rec['hostname'] ?? $rec['reverse_dns'] ?? ''));

            $ip      = htmlspecialchars($rawIp, ENT_QUOTES, 'UTF-8');
            $cnt     = max(1, (int) ($rec['count'] ?? $rec['messages'] ?? 1));
            $spfRaw  = strtolower((string) ($rec['spf_result'] ?? $rec['spf'] ?? 'fail'));
            $dkimRaw = strtolower((string) ($rec['dkim_result'] ?? $rec['dkim'] ?? 'fail'));
            $dispRaw = strtolower((string) ($rec['disposition'] ?? $rec['action'] ?? 'none'));

            $subParts = [];
            if ($rawCtry !== '') {
                $subParts[] = htmlspecialchars($rawCtry, ENT_QUOTES, 'UTF-8');
            }
            if ($rawPtr !== '') {
                $subParts[] = htmlspecialchars($rawPtr, ENT_QUOTES, 'UTF-8');
            }
            $sourceMetaHtml = !empty($subParts)
                ? '<div style="color: #64748b; margin-top: 1px; word-break: break-all;">' . implode(' • ', $subParts) . '</div>'
                : '';

            $spfPass  = ($spfRaw === 'pass');
            $dkimPass = ($dkimRaw === 'pass');
            $isFail   = (!$spfPass && !$dkimPass);

            $rowBg = $isFail
                ? ($cnt > 1 ? '#fef2f2' : ($index % 2 === 1 ? '#fffafa' : '#ffffff'))
                : ($index % 2 === 1 ? '#f8fafc' : '#ffffff');
            $leftBorder = $isFail ? ($cnt > 1 ? '4px solid #b91c1c' : '3px solid #dc2626') : '3px solid #16a34a';
            $ipColor    = ($isFail && $cnt > 1) ? '#991b1b' : '#0f172a';

            $verdictHtml = $isFail
                ? '<div style="color: #dc2626; font-weight: 700; margin-top: 3px;">🚨 ALARM: Nieautoryzowane źródło / Próba spoofingu!</div>'
                : '<div style="color: #15803d; font-weight: 600; margin-top: 3px;">✅ Autoryzowany nadawca (SPF / DKIM PASS)</div>';

            $spfBadgeBg   = $spfPass ? '#dcfce7' : '#dc2626';
            $spfBadgeText = $spfPass ? '#166534' : '#ffffff';
            $spfLabel     = strtoupper(htmlspecialchars($spfRaw, ENT_QUOTES, 'UTF-8'));

            $dkimBadgeBg   = $dkimPass ? '#dcfce7' : '#dc2626';
            $dkimBadgeText = $dkimPass ? '#166534' : '#ffffff';
            $dkimLabel     = strtoupper(htmlspecialchars($dkimRaw, ENT_QUOTES, 'UTF-8'));

            $dispBadgeBg   = $dispRaw === 'reject' ? '#991b1b' : ($dispRaw === 'quarantine' ? '#d97706' : '#e2e8f0');
            $dispBadgeText = ($dispRaw === 'reject' || $dispRaw === 'quarantine') ? '#ffffff' : '#334155';
            $dispLabel     = htmlspecialchars($dispRaw, ENT_QUOTES, 'UTF-8');

            $rowsHtml .= <<<HTML
            <tr>
                <td style="padding: 9px 12px; border-bottom: 1px solid #e2e8f0; background-color: {$rowBg}; border-left: {$leftBorder};">
                    <div style="font-family: monospace; font-weight: 700; color: {$ipColor}; font-size: 12px;">{$ip}</div>
                    {$sourceMetaHtml}
                    {$verdictHtml}
                </td>
                <td align="center" style="padding: 9px 6px; border-bottom: 1px solid #e2e8f0; background-color: {$rowBg}; font-weight: 700; color: #0f172a;">{$cnt}</td>
                <td align="center" style="padding: 9px 6px; border-bottom: 1px solid #e2e8f0; background-color: {$rowBg};">
                    <span style="display: inline-block; background-color: {$spfBadgeBg}; color: {$spfBadgeText}; font-weight: 700; padding: 2px 6px; border-radius: 4px;">{$spfLabel}</span>
                </td>
                <td align="center" style="padding: 9px 6px; border-bottom: 1px solid #e2e8f0; background-color: {$rowBg};">
                    <span style="display: inline-block; background-color: {$dkimBadgeBg}; color: {$dkimBadgeText}; font-weight: 700; padding: 2px 6px; border-radius: 4px;">{$dkimLabel}</span>
                </td>
                <td align="center" style="padding: 9px 8px; border-bottom: 1px solid #e2e8f0; background-color: {$rowBg};">
                    <span style="display: inline-block; background-color: {$dispBadgeBg}; color: {$dispBadgeText}; font-weight: 700; padding: 2px 6px; border-radius: 4px;">{$dispLabel}</span>
                </td>
            </tr>
            HTML;
        }

        if ($rowsHtml === '') {
            $rowsHtml = '<tr><td colspan="5" style="padding: 14px; text-align: center; color: #64748b;">Brak szczegółowych rekordów w tym raporcie.</td></tr>';
        }

        $totalRecordsCount = count($records);
        $dateRangeSuffix = ($dateFrom !== '' && $dateTo !== '')
            ? " <span style=\"color: #64748b;\">({$dateFrom} — {$dateTo} UTC)</span>"
            : '';

        return <<<HTML
<!DOCTYPE html>
<html lang="pl">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>DMARC Vision — Raport {$domain}</title>
</head>
<body style="margin: 0; padding: 0; background-color: #f1f5f9; font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; color: #1e293b;">
    <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="background-color: #f1f5f9; padding: 24px 12px;">
        <tr>
            <td align="center">
                <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="max-width: 720px; background-color: #ffffff; border-radius: 14px; overflow: hidden; border: 1px solid #e2e8f0;">
                    <tr>
                        <td style="background-color: #0f172a; padding: 24px 28px; border-bottom: 4px solid {$accentColor};">
                            <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0">
                                <tr>
                                    <td valign="middle">
                                        <span style="font-size: 20px; font-weight: 800; color: #ffffff;">🛡️ DMARC Vision</span>
                                        <div style="font-size: 12px; color: #94a3b8; margin-top: 4px;">System Monitorowania Bezpieczeństwa Poczty</div>
                                    </td>
                                    <td align="right" valign="middle">
                                        <span style="display: inline-block; background-color: {$accentColor}; color: #ffffff; font-size: 11px; font-weight: 800; text-transform: uppercase; letter-spacing: 0.6px; padding: 6px 12px; border-radius: 999px;">{$badgeText}</span>
                                    </td>
                                </tr>
                            </table>
                        </td>
                    </tr>

                    <tr>
                        <td style="padding: 24px 28px 16px 28px;">
                            <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="background-color: {$bannerBg}; border: 1px solid {$bannerBorder}; border-left: 4px solid {$accentColor}; border-radius: 8px;">
                                <tr>
                                    <td style="padding: 14px 16px;">
                                        <div style="font-size: 15px; font-weight: 700; color: {$bannerTitleColor}; margin-bottom: 4px;">{$bannerHeadline}</div>
                                        <div style="font-size: 13px; color: {$bannerTextColor}; line-height: 1.5;">{$bannerSubline}</div>
                                    </td>
                                </tr>
                            </table>
                        </td>
                    </tr>

                    <tr>
                        <td style="padding: 4px 28px 20px 28px;">
                            <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0">
                                <tr>
                                    <td width="32%" style="background-color: #f8fafc; border: 1px solid #e2e8f0; border-radius: 10px; padding: 14px; text-align: center;">
                                        <div style="font-size: 11px; font-weight: 700; text-transform: uppercase; color: #64748b;">Wszystkie</div>
                                        <div style="font-size: 24px; font-weight: 800; color: #0f172a; margin-top: 4px;">{$totalFormatted}</div>
                                    </td>
                                    <td width="2%"></td>
                                    <td width="32%" style="background-color: #f0fdf4; border: 1px solid #bbf7d0; border-radius: 10px; padding: 14px; text-align: center;">
                                        <div style="font-size: 11px; font-weight: 700; text-transform: uppercase; color: #15803d;">Zgodne (PASS)</div>
                                        <div style="font-size: 24px; font-weight: 800; color: #16a34a; margin-top: 4px;">{$passedFormatted} <span style="font-size: 12px; font-weight: 600;">({$passPct}%)</span></div>
                                    </td>
                                    <td width="2%"></td>
                                    <td width="32%" style="background-color: #fef2f2; border: 1px solid #fecaca; border-radius: 10px; padding: 14px; text-align: center;">
                                        <div style="font-size: 11px; font-weight: 700; text-transform: uppercase; color: #b91c1c;">Błędne (FAIL)</div>
                                        <div style="font-size: 24px; font-weight: 800; color: #dc2626; margin-top: 4px;">{$failedFormatted} <span style="font-size: 12px; font-weight: 600;">({$failPct}%)</span></div>
                                    </td>
                                </tr>
                            </table>
                        </td>
                    </tr>

                    <tr>
                        <td style="padding: 0 28px 22px 28px;">
                            <div style="font-size: 13px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.5px; color: #475569; margin-bottom: 10px;">Metadane raportu</div>
                            <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="border: 1px solid #e2e8f0; border-radius: 10px; border-collapse: separate; overflow: hidden; font-size: 13px;">
                                <tr>
                                    <td width="34%" style="padding: 10px 14px; background-color: #f8fafc; color: #64748b; font-weight: 600; border-bottom: 1px solid #e2e8f0;">Domena</td>
                                    <td style="padding: 10px 14px; background-color: #ffffff; color: #0f172a; font-weight: 700; border-bottom: 1px solid #e2e8f0;">{$domain}</td>
                                </tr>
                                <tr>
                                    <td style="padding: 10px 14px; background-color: #f8fafc; color: #64748b; font-weight: 600; border-bottom: 1px solid #e2e8f0;">Dostawca raportujący</td>
                                    <td style="padding: 10px 14px; background-color: #ffffff; color: #0f172a; font-weight: 600; border-bottom: 1px solid #e2e8f0;">{$orgName}</td>
                                </tr>
                                <tr>
                                    <td style="padding: 10px 14px; background-color: #f8fafc; color: #64748b; font-weight: 600; border-bottom: 1px solid #e2e8f0;">Data raportu</td>
                                    <td style="padding: 10px 14px; background-color: #ffffff; color: #334155; border-bottom: 1px solid #e2e8f0;"><strong>{$dateStr}</strong>{$dateRangeSuffix}</td>
                                </tr>
                                <tr>
                                    <td style="padding: 10px 14px; background-color: #f8fafc; color: #64748b; font-weight: 600; border-bottom: 1px solid #e2e8f0;">ID raportu</td>
                                    <td style="padding: 10px 14px; background-color: #ffffff; font-family: monospace; font-size: 12px; color: #0284c7; border-bottom: 1px solid #e2e8f0;">{$reportId}</td>
                                </tr>
                                <tr>
                                    <td style="padding: 10px 14px; background-color: #f8fafc; color: #64748b; font-weight: 600;">Polityka DNS</td>
                                    <td style="padding: 10px 14px; background-color: #ffffff;">
                                        <span style="display: inline-block; background-color: #e0f2fe; color: #0369a1; font-family: monospace; font-size: 12px; font-weight: 700; padding: 3px 8px; border-radius: 5px;">{$policy}</span>
                                    </td>
                                </tr>
                            </table>
                        </td>
                    </tr>

                    {$topIpsHtml}

                    <tr>
                        <td style="padding: 0 28px 26px 28px;">
                            <div style="font-size: 13px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.5px; color: #475569; margin-bottom: 10px;">
                                Szczegóły rekordów ({$totalRecordsCount} wpisów / {$totalFormatted} wiadomości)
                            </div>
                            <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="border: 1px solid #cbd5e1; border-radius: 10px; border-collapse: separate; overflow: hidden; font-size: 11.5px;">
                                <thead>
                                    <tr style="background-color: #0f172a; color: #f8fafc; text-align: left;">
                                        <th style="padding: 10px 12px; font-weight: 700;">Źródło (IP / Kraj / PTR) &amp; Werdykt</th>
                                        <th align="center" style="padding: 10px 6px; font-weight: 700;">Szt.</th>
                                        <th align="center" style="padding: 10px 6px; font-weight: 700;">SPF</th>
                                        <th align="center" style="padding: 10px 6px; font-weight: 700;">DKIM</th>
                                        <th align="center" style="padding: 10px 8px; font-weight: 700;">Akcja</th>
                                    </tr>
                                </thead>
                                <tbody>
                                    {$rowsHtml}
                                </tbody>
                            </table>
                        </td>
                    </tr>

                    <tr>
                        <td style="background-color: #f8fafc; padding: 18px 28px; border-top: 1px solid #e2e8f0; text-align: center; font-size: 12px; color: #64748b;">
                            Wiadomość wygenerowana automatycznie przez system <strong style="color: #334155;">DMARC Vision</strong>.
                        </td>
                    </tr>
                </table>
            </td>
        </tr>
    </table>
</body>
</html>
HTML;
    }

    /**
     * Natywny klient SMTP (obsługa SSL/TLS na porcie 465 oraz STARTTLS na porcie 587).
     *
     * @param array<string, string> $cfg
     */
    private function sendSmtpMail(array $cfg, string $subject, string $htmlBody): bool
    {
        $host       = trim((string) ($cfg['smtp_host'] ?? ''));
        $port       = (int) ($cfg['smtp_port'] ?? 465);
        $encryption = strtolower(trim((string) ($cfg['smtp_encryption'] ?? 'ssl')));
        $username   = trim((string) ($cfg['smtp_username'] ?? ''));
        $password   = (string) ($cfg['smtp_password'] ?? '');
        $fromEmail  = trim((string) ($cfg['smtp_from_email'] ?? $username));
        $fromName   = trim((string) ($cfg['smtp_from_name'] ?? 'DMARC Vision'));
        $toRaw      = trim((string) ($cfg['smtp_to_email'] ?? ''));

        if ($host === '' || $fromEmail === '' || $toRaw === '') {
            throw new RuntimeException('Brak pełnej konfiguracji SMTP (host, nadawca lub odbiorca).');
        }

        $recipients = array_filter(array_map('trim', explode(',', $toRaw)));
        $transport  = ($encryption === 'ssl' || $port === 465) ? 'ssl://' : 'tcp://';

        $context = stream_context_create([
            'ssl' => [
                'verify_peer'      => true,
                'verify_peer_name' => true,
            ],
        ]);

        $socket = @stream_socket_client(
            $transport . $host . ':' . $port,
            $errno,
            $errstr,
            15,
            STREAM_CLIENT_CONNECT,
            $context
        );

        if (!$socket) {
            throw new RuntimeException("Nie można połączyć z serwerem SMTP {$host}:{$port} ({$errstr}).");
        }

        stream_set_timeout($socket, 15);

        try {
            $this->expectSmtpCode($socket, [220]);
            $this->smtpCommand($socket, 'EHLO dmarc-vision.local', [250]);

            if ($encryption === 'tls' || ($encryption !== 'ssl' && $port === 587)) {
                $this->smtpCommand($socket, 'STARTTLS', [220]);
                if (!stream_socket_enable_crypto($socket, true, STREAM_CRYPTO_METHOD_TLS_CLIENT)) {
                    throw new RuntimeException('Nie udało się uruchomić szyfrowania STARTTLS.');
                }
                $this->smtpCommand($socket, 'EHLO dmarc-vision.local', [250]);
            }

            if ($username !== '') {
                $this->smtpCommand($socket, 'AUTH LOGIN', [334]);
                $this->smtpCommand($socket, base64_encode($username), [334]);
                $this->smtpCommand($socket, base64_encode($password), [235]);
            }

            $this->smtpCommand($socket, "MAIL FROM:<{$fromEmail}>", [250]);
            foreach ($recipients as $rcpt) {
                $this->smtpCommand($socket, "RCPT TO:<{$rcpt}>", [250, 251]);
            }

            $this->smtpCommand($socket, 'DATA', [354]);

            $encodedSubject = '=?UTF-8?B?' . base64_encode($subject) . '?=';
            $encodedFrom    = '=?UTF-8?B?' . base64_encode($fromName) . '?=';
            $toHeader       = implode(', ', $recipients);

            $headers = [
                'Date: ' . date('r'),
                "From: {$encodedFrom} <{$fromEmail}>",
                "To: {$toHeader}",
                "Subject: {$encodedSubject}",
                'MIME-Version: 1.0',
                'Content-Type: text/html; charset=UTF-8',
                'Content-Transfer-Encoding: base64',
            ];

            $payload = implode("\r\n", $headers)
                . "\r\n\r\n"
                . chunk_split(base64_encode($htmlBody), 76, "\r\n")
                . "\r\n.";

            fwrite($socket, $payload . "\r\n");
            $this->expectSmtpCode($socket, [250]);
            $this->smtpCommand($socket, 'QUIT', [221]);

            return true;
        } finally {
            fclose($socket);
        }
    }

    /**
     * @param resource $socket
     * @param array<int, int> $expectedCodes
     */
    private function smtpCommand($socket, string $command, array $expectedCodes): string
    {
        fwrite($socket, $command . "\r\n");
        return $this->expectSmtpCode($socket, $expectedCodes);
    }

    /**
     * @param resource $socket
     * @param array<int, int> $expectedCodes
     */
    private function expectSmtpCode($socket, array $expectedCodes): string
    {
        $response = '';
        while (($line = fgets($socket, 515)) !== false) {
            $response .= $line;
            if (isset($line[3]) && $line[3] === ' ') {
                break;
            }
        }

        $code = (int) substr($response, 0, 3);
        if (!in_array($code, $expectedCodes, true)) {
            throw new RuntimeException('Błąd protokołu SMTP: ' . trim($response));
        }

        return $response;
    }
}
