<?php

declare(strict_types=1);

namespace App;

use PDO;
use RuntimeException;

final class ImapFetcherService
{
    private int $tagCounter = 1;

    public function __construct(
        private readonly PDO $pdo,
        private readonly DmarcAnalyzer $analyzer
    ) {}

    /**
     * @return array<int, array<string, mixed>>
     */
    public function getAllAccounts(): array
    {
        return $this->pdo->query('SELECT * FROM mail_accounts ORDER BY id DESC')->fetchAll();
    }

    public function addAccount(array $data): int
    {
        $mfaMode = in_array($data['mfa_mode'] ?? '', ['none', 'totp_secret', 'manual_24h'], true) ? $data['mfa_mode'] : 'none';
        $mfaFormat = in_array($data['mfa_format'] ?? '', ['plus', 'colon', 'concat', 'only_code'], true) ? $data['mfa_format'] : 'plus';
        $totpSecret = strtoupper(preg_replace('/\s+/', '', (string) ($data['totp_secret'] ?? '')) ?? '');
        $manualCode = trim((string) ($data['manual_mfa_code'] ?? ''));
        $manualExpires = ($mfaMode === 'manual_24h' && $manualCode !== '') ? (time() + 86400) : 0;

        $webmailUrl = trim((string) ($data['webmail_url'] ?? ''));

        $stmt = $this->pdo->prepare('
            INSERT INTO mail_accounts (
                account_name, imap_host, imap_port, imap_encryption,
                username, password, folder, only_unseen, mark_seen,
                webmail_url, mfa_mode, mfa_format, totp_secret, manual_mfa_code, manual_mfa_expires_at,
                mfa_required_alert, mfa_alert_notified_at, is_active, created_at
            ) VALUES (
                :name, :host, :port, :enc,
                :user, :pass, :folder, :unseen, :mseen,
                :webmail_url, :mfa_mode, :mfa_format, :totp_secret, :manual_code, :manual_expires,
                0, 0, 1, :created
            )
        ');
        $stmt->execute([
            ':name' => trim((string) ($data['account_name'] ?? 'Konto DMARC')),
            ':host' => trim((string) ($data['imap_host'] ?? '')),
            ':port' => max(1, (int) ($data['imap_port'] ?? 993)),
            ':enc' => in_array($data['imap_encryption'] ?? '', ['ssl', 'tls', 'none'], true) ? $data['imap_encryption'] : 'ssl',
            ':user' => trim((string) ($data['username'] ?? '')),
            ':pass' => (string) ($data['password'] ?? ''),
            ':folder' => trim((string) ($data['folder'] ?? 'INBOX')) ?: 'INBOX',
            ':unseen' => isset($data['only_unseen']) ? 1 : 0,
            ':mseen' => isset($data['mark_seen']) ? 1 : 0,
            ':webmail_url' => $webmailUrl,
            ':mfa_mode' => $mfaMode,
            ':mfa_format' => $mfaFormat,
            ':totp_secret' => $totpSecret,
            ':manual_code' => $manualCode,
            ':manual_expires' => $manualExpires,
            ':created' => gmdate('Y-m-d H:i:s'),
        ]);

        return (int) $this->pdo->lastInsertId();
    }

    public function getAccountById(int $id): ?array
    {
        $stmt = $this->pdo->prepare('SELECT * FROM mail_accounts WHERE id = :id');
        $stmt->execute([':id' => $id]);
        $row = $stmt->fetch();
        return $row !== false ? $row : null;
    }

    public function updateAccount(int $id, array $data): void
    {
        $existing = $this->getAccountById($id);
        $mfaMode = in_array($data['mfa_mode'] ?? '', ['none', 'totp_secret', 'manual_24h'], true) ? $data['mfa_mode'] : 'none';
        $mfaFormat = in_array($data['mfa_format'] ?? '', ['plus', 'colon', 'concat', 'only_code'], true) ? $data['mfa_format'] : 'plus';

        $rawTotpSecret = trim((string) ($data['totp_secret'] ?? ''));
        $totpSecret = $rawTotpSecret !== ''
            ? strtoupper(preg_replace('/\s+/', '', $rawTotpSecret) ?? '')
            : (string) ($existing['totp_secret'] ?? '');

        $rawManualCode = trim((string) ($data['manual_mfa_code'] ?? ''));
        $manualCode = $rawManualCode !== '' ? $rawManualCode : (string) ($existing['manual_mfa_code'] ?? '');
        $manualExpires = $rawManualCode !== ''
            ? (time() + 86400)
            : (int) ($existing['manual_mfa_expires_at'] ?? 0);

        $webmailUrl = trim((string) ($data['webmail_url'] ?? ''));

        $password = (string) ($data['password'] ?? '');
        if ($password !== '') {
            $stmt = $this->pdo->prepare('
                UPDATE mail_accounts SET
                    account_name = :name,
                    imap_host = :host,
                    imap_port = :port,
                    imap_encryption = :enc,
                    username = :user,
                    password = :pass,
                    folder = :folder,
                    only_unseen = :unseen,
                    mark_seen = :mseen,
                    webmail_url = :webmail_url,
                    mfa_mode = :mfa_mode,
                    mfa_format = :mfa_format,
                    totp_secret = :totp_secret,
                    manual_mfa_code = :manual_code,
                    manual_mfa_expires_at = :manual_expires,
                    mfa_required_alert = 0
                WHERE id = :id
            ');
            $stmt->execute([
                ':id' => $id,
                ':name' => trim((string) ($data['account_name'] ?? 'Konto DMARC')),
                ':host' => trim((string) ($data['imap_host'] ?? '')),
                ':port' => max(1, (int) ($data['imap_port'] ?? 993)),
                ':enc' => in_array($data['imap_encryption'] ?? '', ['ssl', 'tls', 'none'], true) ? $data['imap_encryption'] : 'ssl',
                ':user' => trim((string) ($data['username'] ?? '')),
                ':pass' => $password,
                ':folder' => trim((string) ($data['folder'] ?? 'INBOX')) ?: 'INBOX',
                ':unseen' => isset($data['only_unseen']) ? 1 : 0,
                ':mseen' => isset($data['mark_seen']) ? 1 : 0,
                ':webmail_url' => $webmailUrl,
                ':mfa_mode' => $mfaMode,
                ':mfa_format' => $mfaFormat,
                ':totp_secret' => $totpSecret,
                ':manual_code' => $manualCode,
                ':manual_expires' => $manualExpires,
            ]);
        } else {
            $stmt = $this->pdo->prepare('
                UPDATE mail_accounts SET
                    account_name = :name,
                    imap_host = :host,
                    imap_port = :port,
                    imap_encryption = :enc,
                    username = :user,
                    folder = :folder,
                    only_unseen = :unseen,
                    mark_seen = :mseen,
                    webmail_url = :webmail_url,
                    mfa_mode = :mfa_mode,
                    mfa_format = :mfa_format,
                    totp_secret = :totp_secret,
                    manual_mfa_code = :manual_code,
                    manual_mfa_expires_at = :manual_expires,
                    mfa_required_alert = 0
                WHERE id = :id
            ');
            $stmt->execute([
                ':id' => $id,
                ':name' => trim((string) ($data['account_name'] ?? 'Konto DMARC')),
                ':host' => trim((string) ($data['imap_host'] ?? '')),
                ':port' => max(1, (int) ($data['imap_port'] ?? 993)),
                ':enc' => in_array($data['imap_encryption'] ?? '', ['ssl', 'tls', 'none'], true) ? $data['imap_encryption'] : 'ssl',
                ':user' => trim((string) ($data['username'] ?? '')),
                ':folder' => trim((string) ($data['folder'] ?? 'INBOX')) ?: 'INBOX',
                ':unseen' => isset($data['only_unseen']) ? 1 : 0,
                ':mseen' => isset($data['mark_seen']) ? 1 : 0,
                ':webmail_url' => $webmailUrl,
                ':mfa_mode' => $mfaMode,
                ':mfa_format' => $mfaFormat,
                ':totp_secret' => $totpSecret,
                ':manual_code' => $manualCode,
                ':manual_expires' => $manualExpires,
            ]);
        }
    }

    /**
     * Zapisuje nowy 6-cyfrowy kod MFA z banera Dashboardu / Ustawień, przedłuża sesję na 24h i testuje połączenie.
     *
     * @return array{ok: bool, message: string}
     */
    public function submitManualMfaCode(int $accountId, string $code): array
    {
        $acc = $this->getAccountById($accountId);
        if ($acc === null) {
            return ['ok' => false, 'message' => 'Nie znaleziono wybranego konta IMAP.'];
        }

        $cleanCode = preg_replace('/\s+/', '', trim($code)) ?? '';
        if ($cleanCode === '') {
            return ['ok' => false, 'message' => 'Wpisz jednorazowy kod MFA (np. 6 cyfr z aplikacji Authenticator).'];
        }

        $testCandidate = $acc;
        if (($testCandidate['mfa_mode'] ?? 'none') === 'none') {
            $testCandidate['mfa_mode'] = 'manual_24h';
        }
        $testCandidate['manual_mfa_code'] = $cleanCode;
        $testCandidate['manual_mfa_expires_at'] = time() + 86400;

        $testRes = $this->testConnection($testCandidate);
        if (!$testRes['ok']) {
            return [
                'ok' => false,
                'message' => 'Kod MFA odrzucony przez serwer IMAP: ' . $testRes['message'],
            ];
        }

        $stmt = $this->pdo->prepare("
            UPDATE mail_accounts SET
                mfa_mode = CASE WHEN mfa_mode = 'none' THEN 'manual_24h' ELSE mfa_mode END,
                manual_mfa_code = :code,
                manual_mfa_expires_at = :exp,
                mfa_required_alert = 0,
                last_sync_status = :st
            WHERE id = :id
        ");
        $stmt->execute([
            ':code' => $cleanCode,
            ':exp' => time() + 86400,
            ':st' => 'Sesja MFA odświeżona (ważna przez 24h)',
            ':id' => $accountId,
        ]);

        return [
            'ok' => true,
            'message' => "Kod MFA zaakceptowany! Sesja dla konta «{$acc['account_name']}» została odświeżona na kolejne 24 godziny.",
        ];
    }

    /**
     * Zwraca aktywne konta IMAP, które wymagają wpisania lub odświeżenia kodu MFA.
     *
     * @return array<int, array<string, mixed>>
     */
    public function getAccountsRequiringMfa(): array
    {
        $now = time();
        $stmt = $this->pdo->prepare("
            SELECT * FROM mail_accounts
            WHERE is_active = 1
              AND (
                  mfa_required_alert = 1
                  OR (mfa_mode = 'manual_24h' AND (manual_mfa_code = '' OR manual_mfa_expires_at <= :now))
              )
            ORDER BY id ASC
        ");
        $stmt->execute([':now' => $now]);
        return $stmt->fetchAll();
    }

    public function toggleAccount(int $id): void
    {
        $stmt = $this->pdo->prepare('UPDATE mail_accounts SET is_active = CASE WHEN is_active = 1 THEN 0 ELSE 1 END WHERE id = :id');
        $stmt->execute([':id' => $id]);
    }

    public function deleteAccount(int $id): void
    {
        $stmt = $this->pdo->prepare('DELETE FROM mail_accounts WHERE id = :id');
        $stmt->execute([':id' => $id]);
    }

    /**
     * @return array{ok: bool, message: string}
     */
    public function testConnection(array $account): array
    {
        try {
            $resolvedPass = TotpService::resolveAuthPassword($account);
            $stream = $this->connectImap(
                (string) $account['imap_host'],
                (int) $account['imap_port'],
                (string) $account['imap_encryption'],
                (string) $account['username'],
                $resolvedPass
            );
            $folder = (string) ($account['folder'] ?: 'INBOX');
            $resp = $this->sendCommand($stream, 'EXAMINE ' . $this->quoteImap($folder));
            $this->sendCommand($stream, 'LOGOUT');
            fclose($stream);

            $exists = 0;
            if (preg_match('/\* (\d+) EXISTS/i', $resp, $m)) {
                $exists = (int) $m[1];
            }

            return [
                'ok' => true,
                'message' => "Połączenie udane! Folder '{$folder}' zawiera {$exists} wiadomości.",
            ];
        } catch (\Throwable $e) {
            return [
                'ok' => false,
                'message' => 'Błąd połączenia IMAP: ' . $e->getMessage(),
            ];
        }
    }

    /**
     * @param callable(array<string, mixed>): void|null $progressCallback
     * @return array{accounts: int, messages_scanned: int, imported: int, duplicates: int, errors: string[]}
     */
    public function syncAllActiveAccounts(?callable $progressCallback = null): array
    {
        $lockHandle = $this->acquireSyncLock();
        if ($lockHandle === null) {
            return [
                'accounts' => 0,
                'messages_scanned' => 0,
                'imported' => 0,
                'duplicates' => 0,
                'errors' => ['Synchronizacja poczty już trwa w tle (pominięto równoległe uruchomienie).'],
            ];
        }

        try {
            $stmt = $this->pdo->query('SELECT * FROM mail_accounts WHERE is_active = 1 ORDER BY id ASC');
            $accounts = $stmt->fetchAll();
            $totalAccounts = count($accounts);

            if ($progressCallback !== null) {
                $progressCallback([
                    'stage' => 'init',
                    'message' => $totalAccounts > 0
                        ? "Znaleziono aktywnych skrzynek: {$totalAccounts}. Rozpoczynam pobieranie..."
                        : 'Brak aktywnych skrzynek pocztowych do synchronizacji.',
                    'account_index' => 0,
                    'account_total' => $totalAccounts,
                    'account_name' => '',
                    'current' => 0,
                    'total' => 0,
                    'imported' => 0,
                    'duplicates' => 0,
                ]);
            }

            $summary = [
                'accounts' => $totalAccounts,
                'messages_scanned' => 0,
                'imported' => 0,
                'duplicates' => 0,
                'errors' => [],
            ];

            foreach ($accounts as $idx => $acc) {
                $accNum = $idx + 1;
                $accName = (string) $acc['account_name'];

                $wrappedProgress = null;
                if ($progressCallback !== null) {
                    $wrappedProgress = function (array $ev) use ($progressCallback, $accNum, $totalAccounts, $accName, &$summary): void {
                        $ev['account_index'] = $accNum;
                        $ev['account_total'] = $totalAccounts;
                        $ev['account_name'] = $accName;
                        $ev['total_imported'] = $summary['imported'] + (int) ($ev['imported'] ?? 0);
                        $ev['total_duplicates'] = $summary['duplicates'] + (int) ($ev['duplicates'] ?? 0);
                        $progressCallback($ev);
                    };
                }

                $res = $this->syncSingleAccount((int) $acc['id'], false, $wrappedProgress);
                $summary['messages_scanned'] += $res['messages_scanned'];
                $summary['imported'] += $res['imported'];
                $summary['duplicates'] += $res['duplicates'];
                if ($res['error'] !== null) {
                    $summary['errors'][] = "{$accName}: {$res['error']}";
                }
            }

            Database::setSetting($this->pdo, 'last_auto_sync_ts', (string) time());

            return $summary;
        } finally {
            $this->releaseSyncLock($lockHandle);
        }
    }

    /**
     * @param callable(array<string, mixed>): void|null $progressCallback
     * @return array{messages_scanned: int, imported: int, duplicates: int, error: ?string}
     */
    public function syncSingleAccount(int $accountId, bool $useLock = true, ?callable $progressCallback = null): array
    {
        $lockHandle = null;
        if ($useLock) {
            $lockHandle = $this->acquireSyncLock();
            if ($lockHandle === null) {
                return [
                    'messages_scanned' => 0,
                    'imported' => 0,
                    'duplicates' => 0,
                    'error' => 'Synchronizacja już trwa w tle. Spróbuj ponownie za kilka sekund.',
                ];
            }
        }

        try {
            return $this->doSyncSingleAccount($accountId, $progressCallback);
        } finally {
            if ($lockHandle !== null) {
                $this->releaseSyncLock($lockHandle);
            }
        }
    }

    /**
     * @param callable(array<string, mixed>): void|null $progressCallback
     * @return array{messages_scanned: int, imported: int, duplicates: int, error: ?string}
     */
    private function doSyncSingleAccount(int $accountId, ?callable $progressCallback = null): array
    {
        @set_time_limit(0);

        $stmt = $this->pdo->prepare('SELECT * FROM mail_accounts WHERE id = :id');
        $stmt->execute([':id' => $accountId]);
        $acc = $stmt->fetch();

        if ($acc === false) {
            return ['messages_scanned' => 0, 'imported' => 0, 'duplicates' => 0, 'error' => 'Nie znaleziono konta.'];
        }

        $accName = (string) $acc['account_name'];
        $scanned = 0;
        $imported = 0;
        $duplicates = 0;
        $parseErrors = 0;

        try {
            if ($progressCallback !== null) {
                $progressCallback([
                    'stage' => 'connecting',
                    'message' => "Łączenie z serwerem IMAP ({$acc['imap_host']}) dla konta «{$accName}»...",
                    'account_name' => $accName,
                    'current' => 0,
                    'total' => 0,
                    'imported' => 0,
                    'duplicates' => 0,
                ]);
            }

            $webmailAuthAt = (int) Database::getSetting($this->pdo, 'webmail_auth_at_' . $accountId, '0');
            $isWebmailAuthorized = $webmailAuthAt > 0 && (time() - $webmailAuthAt) < 86400;

            if ($isWebmailAuthorized) {
                $resolvedPass = (string) ($acc['password'] ?? '');
            } else {
                if (($acc['mfa_mode'] ?? 'none') === 'manual_24h') {
                    $expTs = (int) ($acc['manual_mfa_expires_at'] ?? 0);
                    if (trim((string) ($acc['manual_mfa_code'] ?? '')) === '' || ($expTs > 0 && $expTs <= time())) {
                        throw new RuntimeException('Wygasła 24-godzinna sesja MFA (2FA). Wpisz nowy 6-cyfrowy kod MFA w panelu DMARC Vision.');
                    }
                }
                $resolvedPass = TotpService::resolveAuthPassword($acc);
            }
            $stream = $this->connectImap(
                (string) $acc['imap_host'],
                (int) $acc['imap_port'],
                (string) $acc['imap_encryption'],
                (string) $acc['username'],
                $resolvedPass
            );

            $folder = (string) ($acc['folder'] ?: 'INBOX');
            $this->sendCommand($stream, 'SELECT ' . $this->quoteImap($folder));

            if ($progressCallback !== null) {
                $progressCallback([
                    'stage' => 'searching',
                    'message' => "Przeszukiwanie folderu «{$folder}» na koncie «{$accName}»...",
                    'account_name' => $accName,
                    'current' => 0,
                    'total' => 0,
                    'imported' => 0,
                    'duplicates' => 0,
                ]);
            }

            $criteria = ((int) $acc['only_unseen']) === 1 ? 'UNSEEN' : 'ALL';
            $searchResp = $this->sendCommand($stream, "UID SEARCH {$criteria}");

            $uids = [];
            if (preg_match_all('/^\* SEARCH([^\r\n]*)/im', $searchResp, $matches)) {
                foreach ($matches[1] as $rawIds) {
                    $rawIds = trim($rawIds);
                    if ($rawIds !== '') {
                        foreach (preg_split('/\s+/', $rawIds) ?: [] as $idStr) {
                            $idVal = (int) $idStr;
                            if ($idVal > 0) {
                                $uids[] = $idVal;
                            }
                        }
                    }
                }
            }
            $uids = array_values(array_unique($uids));

            // Zwiększony limit do 2500 najnowszych wiadomości, aby pobrać pełną historię bez obcinania starszych miesięcy
            if (count($uids) > 2500) {
                $uids = array_slice($uids, -2500);
            }

            $totalUids = count($uids);

            if ($progressCallback !== null) {
                $progressCallback([
                    'stage' => 'fetching',
                    'message' => $totalUids > 0
                        ? "Znaleziono {$totalUids} wiadomości do analizy na koncie «{$accName}»."
                        : "Brak nowych wiadomości do pobrania na koncie «{$accName}».",
                    'account_name' => $accName,
                    'current' => 0,
                    'total' => $totalUids,
                    'imported' => 0,
                    'duplicates' => 0,
                ]);
            }

            foreach ($uids as $uid) {
                $scanned++;

                if ($progressCallback !== null) {
                    $progressCallback([
                        'stage' => 'fetching',
                        'message' => "Pobieranie i analiza wiadomości {$scanned} z {$totalUids} (konto: «{$accName}»)...",
                        'account_name' => $accName,
                        'current' => $scanned,
                        'total' => $totalUids,
                        'imported' => $imported,
                        'duplicates' => $duplicates,
                    ]);
                }

                $rawEmail = $this->fetchRawMessageByUid($stream, $uid);
                if ($rawEmail === '') {
                    continue;
                }

                $attachments = $this->extractAttachmentsFromRawEmail($rawEmail);
                $processedAnyReport = false;

                foreach ($attachments as $att) {
                    try {
                        $res = $this->analyzer->importFromBinaryContent($att['content'], $att['filename']);
                        $imported += $res['imported'];
                        $duplicates += $res['duplicates'];
                        if ($res['imported'] > 0 || $res['duplicates'] > 0) {
                            $processedAnyReport = true;
                        }
                    } catch (\Throwable $e) {
                        $parseErrors++;
                        error_log("[DMARC Vision Attachment Error] UID {$uid} ({$att['filename']}): " . $e->getMessage());
                    }
                }

                if ($processedAnyReport && ((int) $acc['mark_seen']) === 1) {
                    $this->sendCommand($stream, "UID STORE {$uid} +FLAGS (\\Seen)");
                }
            }

            $this->sendCommand($stream, 'LOGOUT');
            fclose($stream);

            $statusText = "OK (Przeskanowano: {$scanned}, Nowe: {$imported}, Duplikaty: {$duplicates}"
                . ($parseErrors > 0 ? ", Pominięte załączniki: {$parseErrors}" : '') . ')';
            $this->updateAccountSyncStatus($accountId, $statusText);
            $this->pdo->prepare('UPDATE mail_accounts SET mfa_required_alert = 0 WHERE id = :id')->execute([':id' => $accountId]);

            if ($progressCallback !== null) {
                $progressCallback([
                    'stage' => 'account_done',
                    'message' => "Zakończono konto «{$accName}»: przeskanowano {$scanned}, nowe raporty: {$imported}, duplikaty: {$duplicates}.",
                    'account_name' => $accName,
                    'current' => $totalUids,
                    'total' => $totalUids,
                    'imported' => $imported,
                    'duplicates' => $duplicates,
                ]);
            }

            return [
                'messages_scanned' => $scanned,
                'imported' => $imported,
                'duplicates' => $duplicates,
                'error' => null,
            ];
        } catch (\Throwable $e) {
            if ($this->pdo->inTransaction()) {
                $this->pdo->rollBack();
            }
            $err = $e->getMessage();
            $this->updateAccountSyncStatus($accountId, 'Błąd: ' . $err);

            $mfaMode = (string) ($acc['mfa_mode'] ?? 'none');
            $isAuthOrMfaErr = $mfaMode !== 'none'
                || stripos($err, 'MFA') !== false
                || stripos($err, '2FA') !== false
                || stripos($err, 'OTP') !== false
                || stripos($err, 'TOTP') !== false
                || stripos($err, 'AUTHENTICATIONFAILED') !== false;

            if ($isAuthOrMfaErr) {
                $lastNotified = (int) ($acc['mfa_alert_notified_at'] ?? 0);
                $shouldSendAlert = (time() - $lastNotified) >= 21600; // maks. 1 alert e-mail co 6 godzin dla tego konta
                $this->pdo->prepare('
                    UPDATE mail_accounts SET
                        mfa_required_alert = 1,
                        mfa_alert_notified_at = CASE WHEN :send = 1 THEN :now ELSE mfa_alert_notified_at END
                    WHERE id = :id
                ')->execute([
                    ':send' => $shouldSendAlert ? 1 : 0,
                    ':now' => time(),
                    ':id' => $accountId,
                ]);

                if ($shouldSendAlert) {
                    $notifier = new NotificationService($this->pdo);
                    $notifier->sendMfaRequiredAlert($acc, $err);
                }
            }

            return [
                'messages_scanned' => $scanned,
                'imported' => $imported,
                'duplicates' => $duplicates,
                'error' => $err,
            ];
        }
    }

    private function updateAccountSyncStatus(int $id, string $status): void
    {
        try {
            if ($this->pdo->inTransaction()) {
                $this->pdo->rollBack();
            }
            $stmt = $this->pdo->prepare('UPDATE mail_accounts SET last_sync_at = :ts, last_sync_status = :st WHERE id = :id');
            $stmt->execute([
                ':ts' => gmdate('Y-m-d H:i:s') . ' UTC',
                ':st' => mb_substr($status, 0, 500),
                ':id' => $id,
            ]);
        } catch (\Throwable $e) {
            error_log('[DMARC Vision SyncStatus Error] ' . $e->getMessage());
        }
    }

    /**
     * @return resource|null
     */
    private function acquireSyncLock()
    {
        $lockPath = sys_get_temp_dir() . '/dmarc_vision_imap_sync.lock';
        $fp = @fopen($lockPath, 'c');
        if ($fp === false) {
            return null;
        }
        @chmod($lockPath, 0666);
        if (!flock($fp, LOCK_EX | LOCK_NB)) {
            fclose($fp);
            return null;
        }
        return $fp;
    }

    /**
     * @param resource $fp
     */
    private function releaseSyncLock($fp): void
    {
        @flock($fp, LOCK_UN);
        @fclose($fp);
    }

    /**
     * @return resource
     */
    private function connectImap(string $host, int $port, string $encryption, string $user, string $pass)
    {
        if ($host === '' || $user === '') {
            throw new RuntimeException('Adres serwera IMAP oraz login są wymagane.');
        }

        $transport = ($encryption === 'ssl') ? "ssl://{$host}:{$port}" : "tcp://{$host}:{$port}";
        $context = stream_context_create([
            'ssl' => [
                'verify_peer' => false,
                'verify_peer_name' => false,
            ],
        ]);

        $errno = 0;
        $errstr = '';
        $stream = @stream_socket_client($transport, $errno, $errstr, 15, STREAM_CLIENT_CONNECT, $context);
        if ($stream === false) {
            throw new RuntimeException("Nie można połączyć z {$host}:{$port} ({$errstr}).");
        }

        stream_set_timeout($stream, 30);
        $greeting = fgets($stream, 4096);
        if ($greeting === false || !str_starts_with($greeting, '* OK')) {
            fclose($stream);
            throw new RuntimeException('Nieprawidłowe powitanie serwera IMAP.');
        }

        if ($encryption === 'tls') {
            $this->sendCommand($stream, 'STARTTLS');
            if (!@stream_socket_enable_crypto($stream, true, STREAM_CRYPTO_METHOD_TLS_CLIENT)) {
                fclose($stream);
                throw new RuntimeException('Nie udało się nawiązać szyfrowania STARTTLS.');
            }
        }

        $this->sendCommand($stream, 'LOGIN ' . $this->quoteImap($user) . ' ' . $this->quoteImap($pass));

        return $stream;
    }

    /**
     * @param resource $stream
     */
    private function sendCommand($stream, string $command): string
    {
        $tag = 'A' . str_pad((string) $this->tagCounter++, 4, '0', STR_PAD_LEFT);
        fwrite($stream, "{$tag} {$command}\r\n");

        $response = '';
        while (($line = fgets($stream, 16384)) !== false) {
            $response .= $line;
            if (str_starts_with($line, "{$tag} ")) {
                $statusPart = substr($line, strlen($tag) + 1);
                if (!str_starts_with($statusPart, 'OK')) {
                    throw new RuntimeException(trim($statusPart));
                }
                return $response;
            }
        }

        throw new RuntimeException('Przekroczono czas oczekiwania na odpowiedź serwera IMAP.');
    }

    /**
     * @param resource $stream
     */
    private function fetchRawMessageByUid($stream, int $uid): string
    {
        $tag = 'A' . str_pad((string) $this->tagCounter++, 4, '0', STR_PAD_LEFT);
        fwrite($stream, "{$tag} UID FETCH {$uid} (BODY.PEEK[])\r\n");

        $rawBody = '';
        while (($line = fgets($stream, 16384)) !== false) {
            if (str_starts_with($line, "{$tag} ")) {
                break;
            }

            if (preg_match('/\{(\d+)\}\r?\n$/', $line, $m)) {
                $bytesToRead = (int) $m[1];
                $chunkBuffer = '';
                while (strlen($chunkBuffer) < $bytesToRead) {
                    $chunk = fread($stream, min(16384, $bytesToRead - strlen($chunkBuffer)));
                    if ($chunk === false || $chunk === '') {
                        break;
                    }
                    $chunkBuffer .= $chunk;
                }
                if (strlen($chunkBuffer) > strlen($rawBody)) {
                    $rawBody = $chunkBuffer;
                }
            }
        }

        return $rawBody;
    }

    /**
     * @return array<int, array{filename: string, content: string}>
     */
    private function extractAttachmentsFromRawEmail(string $rawEmail): array
    {
        $attachments = [];
        $this->parseMimeEntity($rawEmail, $attachments);
        return $attachments;
    }

    /**
     * Parsuje hierarchię MIME wiadomości (obsługuje multipart/*, zagnieżdżone wiadomości,
     * parametry RFC 2231 filename*0*=... / filename*=utf-8''..., oraz bezpośrednie załączniki
     * w głównym ciele maila bez struktury multipart — typowe dla wp.pl, o2.pl, interia.pl, outlook.com, google.com).
     *
     * @param array<int, array{filename: string, content: string}> $attachments
     */
    private function parseMimeEntity(string $entityRaw, array &$attachments): void
    {
        $parts = preg_split("/\r?\n\r?\n/", $entityRaw, 2);
        if ($parts === false || count($parts) < 2) {
            return;
        }

        [$rawHeaders, $body] = $parts;
        // Rozwinięcie wielowierszowych nagłówków (RFC 5322 folding)
        $unfoldedHeaders = preg_replace("/\r?\n[ \t]+/", ' ', $rawHeaders) ?? $rawHeaders;

        $contentTypeHeader = '';
        if (preg_match('/^Content-Type:\s*(.+)$/im', $unfoldedHeaders, $m)) {
            $contentTypeHeader = trim($m[1]);
        }

        $contentDispHeader = '';
        if (preg_match('/^Content-Disposition:\s*(.+)$/im', $unfoldedHeaders, $m)) {
            $contentDispHeader = trim($m[1]);
        }

        // Rekurencyjne rozbicie części multipart/*
        if (stripos($contentTypeHeader, 'multipart/') !== false) {
            if (preg_match('/boundary\s*=\s*(?:"([^"]+)"|\'([^\']+)\'|([^;\s\r\n]+))/i', $contentTypeHeader, $bm)) {
                $boundary = $bm[1] !== '' ? $bm[1] : ($bm[2] !== '' ? $bm[2] : $bm[3]);
                $subParts = explode('--' . $boundary, $body);
                foreach ($subParts as $sub) {
                    $subTrimmed = ltrim($sub, "\r\n");
                    if ($subTrimmed === '' || str_starts_with($subTrimmed, '--')) {
                        continue;
                    }
                    $this->parseMimeEntity($subTrimmed, $attachments);
                }
            }
            return;
        }

        // Obsługa zagnieżdżonej wiadomości message/rfc822
        if (stripos($contentTypeHeader, 'message/rfc822') !== false) {
            $this->parseMimeEntity(ltrim($body, "\r\n"), $attachments);
            return;
        }

        $mimeType = strtolower(trim(explode(';', $contentTypeHeader)[0] ?? ''));
        $filename = $this->extractFilenameFromHeaders($contentDispHeader, $contentTypeHeader);

        // Jeśli brak jawnej nazwy pliku, sprawdź czy sam Content-Type wskazuje bezpośrednio na archiwum/XML DMARC
        if ($filename === null || $filename === '') {
            $inferredExt = match ($mimeType) {
                'application/zip', 'application/x-zip-compressed', 'application/x-zip' => 'zip',
                'application/gzip', 'application/x-gzip', 'application/x-compressed' => 'gz',
                'application/xml', 'text/xml' => 'xml',
                default => null,
            };

            if ($inferredExt !== null) {
                $filename = 'dmarc_report_' . substr(md5($body), 0, 10) . '.' . $inferredExt;
            } elseif ($mimeType === 'application/octet-stream') {
                // Wykryj format po sygnaturze binarnej (magiczne bajty PK.. dla ZIP lub 1f 8b dla GZIP)
                $previewDecoded = $this->decodeTransferBody($unfoldedHeaders, substr($body, 0, 256));
                if (str_starts_with($previewDecoded, "PK\x03\x04")) {
                    $filename = 'dmarc_report_' . substr(md5($body), 0, 10) . '.zip';
                } elseif (str_starts_with($previewDecoded, "\x1f\x8b")) {
                    $filename = 'dmarc_report_' . substr(md5($body), 0, 10) . '.gz';
                }
            }
        }

        if ($filename === null || $filename === '') {
            return;
        }

        $ext = strtolower(pathinfo($filename, PATHINFO_EXTENSION));
        if (!in_array($ext, ['zip', 'gz', 'xml'], true)) {
            return;
        }

        $decodedBody = $this->decodeTransferBody($unfoldedHeaders, $body);
        if ($decodedBody !== '') {
            $attachments[] = [
                'filename' => $filename,
                'content' => $decodedBody,
            ];
        }
    }

    private function decodeTransferBody(string $unfoldedHeaders, string $body): string
    {
        $encoding = '';
        if (preg_match('/^Content-Transfer-Encoding:\s*([^\r\n;]+)/im', $unfoldedHeaders, $em)) {
            $encoding = strtolower(trim($em[1]));
        }

        return match ($encoding) {
            'base64' => base64_decode(preg_replace('/\s+/', '', $body) ?? '', true) ?: '',
            'quoted-printable' => quoted_printable_decode($body),
            default => $body,
        };
    }

    /**
     * Wyodrębnia nazwę pliku z Content-Disposition lub Content-Type,
     * obsługując zarówno klasyczne filename="...", jak i RFC 2231 (filename*=utf-8''..., filename*0*=...; filename*1*=...).
     */
    private function extractFilenameFromHeaders(string $contentDisp, string $contentType): ?string
    {
        foreach ([$contentDisp, $contentType] as $header) {
            if ($header === '') {
                continue;
            }

            // 1. Wieloczęściowe parametry RFC 2231: filename*0*=...; filename*1*=... lub name*0*=...
            if (preg_match_all('/(?:filename|name)\*(\d+)\*?\s*=\s*(?:"([^"]*)"|\'([^\']*)\'|([^;\r\n]+))/i', $header, $multiMatches, PREG_SET_ORDER)) {
                usort($multiMatches, static fn(array $a, array $b): int => ((int) $a[1]) <=> ((int) $b[1]));
                $combined = '';
                $isRfc2231Encoded = false;
                foreach ($multiMatches as $idx => $m) {
                    $val = $m[2] !== '' ? $m[2] : ($m[3] !== '' ? $m[3] : trim($m[4]));
                    if ($idx === 0 && str_contains($m[0], '*=')) {
                        $isRfc2231Encoded = true;
                    }
                    $combined .= $val;
                }
                if ($combined !== '') {
                    return $isRfc2231Encoded
                        ? $this->decodeRfc2231Value($combined)
                        : $this->decodeMimeHeader($combined);
                }
            }

            // 2. Pojedynczy parametr RFC 2231: filename*=utf-8''... lub name*=utf-8''...
            if (preg_match('/(?:filename|name)\*\s*=\s*(?:"([^"]*)"|\'([^\']*)\'|([^;\r\n]+))/i', $header, $rfcMatch)) {
                $val = $rfcMatch[1] !== '' ? $rfcMatch[1] : ($rfcMatch[2] !== '' ? $rfcMatch[2] : trim($rfcMatch[3]));
                if ($val !== '') {
                    return $this->decodeRfc2231Value($val);
                }
            }

            // 3. Standardowy parametr: filename="..." lub filename=bez_cudzyslowu
            if (preg_match('/(?:filename|name)\s*=\s*(?:"([^"]+)"|\'([^\']+)\'|([^;\s\r\n]+))/i', $header, $stdMatch)) {
                $val = $stdMatch[1] !== '' ? $stdMatch[1] : ($stdMatch[2] !== '' ? $stdMatch[2] : trim($stdMatch[3]));
                if ($val !== '') {
                    return $this->decodeMimeHeader($val);
                }
            }
        }

        return null;
    }

    private function decodeRfc2231Value(string $value): string
    {
        // Format: charset'language'url_encoded_text (np. utf-8''interia.pl!example.com!123!456.zip)
        if (preg_match("/^([^']*)'[^']*'(.*)$/", $value, $m)) {
            $charset = trim($m[1]) ?: 'UTF-8';
            $decoded = rawurldecode($m[2]);
            if (strcasecmp($charset, 'UTF-8') !== 0 && function_exists('mb_convert_encoding')) {
                $converted = @mb_convert_encoding($decoded, 'UTF-8', $charset);
                if ($converted !== false) {
                    return $converted;
                }
            }
            return $decoded;
        }
        return rawurldecode($value);
    }

    private function decodeMimeHeader(string $value): string
    {
        if (function_exists('iconv_mime_decode')) {
            $decoded = @iconv_mime_decode($value, ICONV_MIME_DECODE_CONTINUE_ON_ERROR, 'UTF-8');
            if ($decoded !== false) {
                return $decoded;
            }
        }
        return $value;
    }

    private function quoteImap(string $str): string
    {
        $escaped = str_replace(['\\', '"'], ['\\\\', '\\"'], $str);
        return '"' . $escaped . '"';
    }
}
