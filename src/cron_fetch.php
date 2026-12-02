<?php

declare(strict_types=1);

require_once __DIR__ . '/Database.php';
require_once __DIR__ . '/IpIntelligenceService.php';
require_once __DIR__ . '/TotpService.php';
require_once __DIR__ . '/DmarcReportDTO.php';
require_once __DIR__ . '/NotificationService.php';
require_once __DIR__ . '/DmarcAnalyzer.php';
require_once __DIR__ . '/ImapFetcherService.php';

use App\Database;
use App\DmarcAnalyzer;
use App\ImapFetcherService;

try {
    $pdo = Database::getConnection();
    $intervalMinutes = (int) Database::getSetting($pdo, 'sync_interval_minutes', '10');

    // 0 oznacza wyłączone automatyczne pobieranie
    if ($intervalMinutes <= 0) {
        exit(0);
    }
    if ($intervalMinutes < 10) {
        $intervalMinutes = 10;
    }

    $lastSyncTs = (int) Database::getSetting($pdo, 'last_auto_sync_ts', '0');
    $now = time();

    if (($now - $lastSyncTs) < ($intervalMinutes * 60)) {
        exit(0);
    }

    $analyzer = new DmarcAnalyzer($pdo);
    $imap = new ImapFetcherService($pdo, $analyzer);
    $res = $imap->syncAllActiveAccounts();

    $errInfo = $res['errors'] !== [] ? ' | Błędy: ' . implode('; ', $res['errors']) : '';
    echo '[' . gmdate('Y-m-d H:i:s') . " UTC] Auto-sync (co {$intervalMinutes} min). Kont: {$res['accounts']}, Przeskanowano: {$res['messages_scanned']}, Nowe: {$res['imported']}, Duplikaty: {$res['duplicates']}{$errInfo}" . PHP_EOL;
} catch (Throwable $e) {
    fwrite(STDERR, 'CRON Error: ' . $e->getMessage() . PHP_EOL);
    exit(1);
}
