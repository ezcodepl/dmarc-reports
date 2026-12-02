<?php

declare(strict_types=1);

namespace App;

use PDO;
use RuntimeException;

final class Database
{
    private static ?PDO $pdo = null;

    public static function getConnection(): PDO
    {
        if (self::$pdo !== null) {
            return self::$pdo;
        }

        $dataDir = __DIR__ . '/../data';
        if (!is_dir($dataDir)) {
            if (!@mkdir($dataDir, 0775, true) && !is_dir($dataDir)) {
                throw new RuntimeException("Nie można utworzyć katalogu bazy danych SQLite: {$dataDir}");
            }
        }

        @chmod($dataDir, 0775);

        if (!is_writable($dataDir)) {
            throw new RuntimeException("Katalog bazy danych ({$dataDir}) nie ma uprawnień do zapisu dla użytkownika serwera WWW.");
        }

        $dbPath = $dataDir . '/dmarc.sqlite';
        if (file_exists($dbPath) && !is_writable($dbPath)) {
            @chmod($dbPath, 0664);
            if (!is_writable($dbPath)) {
                throw new RuntimeException("Plik bazy danych ({$dbPath}) jest tylko do odczytu (readonly).");
            }
        }

        $pdo = new PDO('sqlite:' . $dbPath, null, null, [
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
            PDO::ATTR_TIMEOUT => 15,
        ]);

        // Kluczowe ustawienia zapobiegające błędom "database is locked" przy współbieżnym dostępie (WWW + CRON)
        $pdo->exec('PRAGMA busy_timeout = 15000;');
        $pdo->exec('PRAGMA journal_mode = WAL;');
        $pdo->exec('PRAGMA synchronous = NORMAL;');
        $pdo->exec('PRAGMA foreign_keys = ON;');

        self::initSchema($pdo);

        @chmod($dbPath, 0664);
        @chmod($dbPath . '-wal', 0664);
        @chmod($dbPath . '-shm', 0664);

        self::$pdo = $pdo;

        return self::$pdo;
    }

    private static function initSchema(PDO $pdo): void
    {
        $pdo->exec("
            CREATE TABLE IF NOT EXISTS reports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                report_hash TEXT NOT NULL UNIQUE,
                report_date TEXT NOT NULL,
                begin_ts INTEGER NOT NULL,
                end_ts INTEGER NOT NULL,
                org_name TEXT NOT NULL,
                report_id TEXT NOT NULL,
                domain TEXT NOT NULL,
                policy_p TEXT NOT NULL,
                policy_sp TEXT NOT NULL,
                adkim TEXT NOT NULL,
                aspf TEXT NOT NULL,
                pct INTEGER NOT NULL,
                total_messages INTEGER NOT NULL,
                passed_messages INTEGER NOT NULL,
                failed_messages INTEGER NOT NULL,
                has_arc_warnings INTEGER NOT NULL DEFAULT 0,
                security_status TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS report_records (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                report_db_id INTEGER NOT NULL,
                source_ip TEXT NOT NULL,
                hostname TEXT NOT NULL,
                country_code TEXT NOT NULL DEFAULT '??',
                country_name TEXT NOT NULL DEFAULT 'Nieznany',
                msg_count INTEGER NOT NULL,
                disposition TEXT NOT NULL,
                dkim_eval TEXT NOT NULL,
                spf_eval TEXT NOT NULL,
                header_from TEXT NOT NULL,
                auth_dkim_domain TEXT NOT NULL,
                auth_dkim_result TEXT NOT NULL,
                auth_spf_domain TEXT NOT NULL,
                auth_spf_result TEXT NOT NULL,
                reasons_json TEXT NOT NULL,
                arc_fail INTEGER NOT NULL DEFAULT 0,
                is_pass INTEGER NOT NULL DEFAULT 1,
                verdict_level TEXT NOT NULL,
                verdict_title TEXT NOT NULL,
                verdict_description TEXT NOT NULL,
                FOREIGN KEY (report_db_id) REFERENCES reports(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS ip_geo_cache (
                ip TEXT PRIMARY KEY,
                country_code TEXT NOT NULL,
                country_name TEXT NOT NULL,
                updated_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS mail_accounts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                account_name TEXT NOT NULL,
                imap_host TEXT NOT NULL,
                imap_port INTEGER NOT NULL DEFAULT 993,
                imap_encryption TEXT NOT NULL DEFAULT 'ssl',
                username TEXT NOT NULL,
                password TEXT NOT NULL,
                folder TEXT NOT NULL DEFAULT 'INBOX',
                only_unseen INTEGER NOT NULL DEFAULT 1,
                mark_seen INTEGER NOT NULL DEFAULT 1,
                is_active INTEGER NOT NULL DEFAULT 1,
                last_sync_at TEXT DEFAULT NULL,
                last_sync_status TEXT DEFAULT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS app_settings (
                setting_key TEXT PRIMARY KEY,
                setting_value TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_reports_date ON reports(report_date DESC);
            CREATE INDEX IF NOT EXISTS idx_reports_begin ON reports(begin_ts DESC);
            CREATE INDEX IF NOT EXISTS idx_records_report ON report_records(report_db_id);
            CREATE INDEX IF NOT EXISTS idx_records_ip ON report_records(source_ip);
        ");

        $defaults = [
            'sync_interval_minutes' => '5',
            'last_auto_sync_ts' => '0',
            'notify_enabled' => '0',
            'notify_recipient' => '',
            'notify_on_critical' => '1',
            'notify_on_warning' => '0',
            'smtp_host' => '',
            'smtp_port' => '465',
            'smtp_encryption' => 'ssl',
            'smtp_username' => '',
            'smtp_password' => '',
            'smtp_from_email' => '',
            'smtp_from_name' => 'DMARC Vision Alert',
        ];

        $ins = $pdo->prepare('INSERT OR IGNORE INTO app_settings (setting_key, setting_value) VALUES (:k, :v)');
        foreach ($defaults as $k => $v) {
            $ins->execute([':k' => $k, ':v' => $v]);
        }

        // Bezpieczna migracja kolumn MFA dla istniejących baz danych SQLite
        $colsStmt = $pdo->query('PRAGMA table_info(mail_accounts)');
        $existingCols = [];
        foreach ($colsStmt->fetchAll() as $colInfo) {
            $existingCols[(string) $colInfo['name']] = true;
        }

        $mfaColumns = [
            'webmail_url' => "TEXT NOT NULL DEFAULT ''",
            'mfa_mode' => "TEXT NOT NULL DEFAULT 'none'",
            'mfa_format' => "TEXT NOT NULL DEFAULT 'plus'",
            'totp_secret' => "TEXT NOT NULL DEFAULT ''",
            'manual_mfa_code' => "TEXT NOT NULL DEFAULT ''",
            'manual_mfa_expires_at' => "INTEGER NOT NULL DEFAULT 0",
            'mfa_required_alert' => "INTEGER NOT NULL DEFAULT 0",
            'mfa_alert_notified_at' => "INTEGER NOT NULL DEFAULT 0",
        ];

        foreach ($mfaColumns as $colName => $colDef) {
            if (!isset($existingCols[$colName])) {
                $pdo->exec("ALTER TABLE mail_accounts ADD COLUMN {$colName} {$colDef}");
            }
        }
    }

    public static function getSetting(PDO $pdo, string $key, string $default = ''): string
    {
        $stmt = $pdo->prepare('SELECT setting_value FROM app_settings WHERE setting_key = :k');
        $stmt->execute([':k' => $key]);
        $val = $stmt->fetchColumn();
        return $val !== false ? (string) $val : $default;
    }

    public static function setSetting(PDO $pdo, string $key, string $value): void
    {
        $stmt = $pdo->prepare('INSERT OR REPLACE INTO app_settings (setting_key, setting_value) VALUES (:k, :v)');
        $stmt->execute([':k' => $key, ':v' => $value]);
    }

    /**
     * @return array<string, string>
     */
    public static function getAllSettings(PDO $pdo): array
    {
        $rows = $pdo->query('SELECT setting_key, setting_value FROM app_settings')->fetchAll();
        $out = [];
        foreach ($rows as $r) {
            $out[$r['setting_key']] = (string) $r['setting_value'];
        }
        return $out;
    }
}
