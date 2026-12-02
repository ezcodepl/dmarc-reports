<?php

declare(strict_types=1);

namespace App;

use InvalidArgumentException;
use PDO;

/**
 * Moduł Authenticator 2FA: przechowuje klucze TOTP (z kodu QR / linku otpauth://
 * albo wpisane ręcznie) i generuje kody na żywo. Tabela mfa_tokens jest tworzona
 * w Database::initSchema().
 */
final class MfaAuthenticatorService
{
    public function __construct(private readonly PDO $pdo)
    {
    }

    /**
     * @return array{issuer: string, label: string, secret: string, digits: int, period: int}
     */
    public static function parseOtpAuthUri(string $uri): array
    {
        $uri = trim($uri);
        if (!str_starts_with(strtolower($uri), 'otpauth://totp/')) {
            throw new InvalidArgumentException('Nieprawidłowy format. Wymagany prefiks otpauth://totp/');
        }

        $parts = parse_url($uri);
        if ($parts === false || empty($parts['query'])) {
            throw new InvalidArgumentException('Brak parametrów w linku otpauth://');
        }

        parse_str((string) $parts['query'], $query);
        $secret = self::normalizeSecret(self::stringParam($query, 'secret'));
        if ($secret === '') {
            throw new InvalidArgumentException('Link otpauth:// nie zawiera poprawnego klucza secret.');
        }

        $rawPath = rawurldecode(ltrim((string) ($parts['path'] ?? ''), '/'));
        $issuerFromPath = '';
        $label = $rawPath;
        if (str_contains($rawPath, ':')) {
            [$issuerFromPath, $label] = explode(':', $rawPath, 2);
        }

        $issuer = trim(self::stringParam($query, 'issuer', $issuerFromPath));
        $label = trim($label) !== '' ? trim($label) : ($issuer !== '' ? $issuer : 'Konto 2FA');

        $digits = (int) self::stringParam($query, 'digits', '6');
        $digits = in_array($digits, [6, 8], true) ? $digits : 6;

        $period = max(15, min(120, (int) self::stringParam($query, 'period', '30')));

        return [
            'issuer' => $issuer,
            'label' => $label,
            'secret' => $secret,
            'digits' => $digits,
            'period' => $period,
        ];
    }

    public function addToken(string $label, string $secret, string $issuer = '', int $digits = 6, int $period = 30): int
    {
        $cleanSecret = self::normalizeSecret($secret);
        if (strlen($cleanSecret) < 8) {
            throw new InvalidArgumentException('Klucz sekretny Base32 jest za krótki lub zawiera nieprawidłowe znaki.');
        }

        $stmt = $this->pdo->prepare(
            'INSERT INTO mfa_tokens (issuer, label, secret, digits, period)
             VALUES (:issuer, :label, :secret, :digits, :period)'
        );
        $stmt->execute([
            ':issuer' => trim($issuer),
            ':label' => trim($label) !== '' ? trim($label) : 'Konto 2FA',
            ':secret' => $cleanSecret,
            ':digits' => in_array($digits, [6, 8], true) ? $digits : 6,
            ':period' => max(15, min(120, $period)),
        ]);

        return (int) $this->pdo->lastInsertId();
    }

    public function deleteToken(int $id): void
    {
        $stmt = $this->pdo->prepare('DELETE FROM mfa_tokens WHERE id = :id');
        $stmt->execute([':id' => $id]);
    }

    /**
     * Przypisuje klucz TOTP do skrzynki IMAP (tryb automatycznego kodu TOTP).
     */
    public function assignToAccount(int $tokenId, int $accountId): void
    {
        $tokStmt = $this->pdo->prepare('SELECT secret FROM mfa_tokens WHERE id = :id');
        $tokStmt->execute([':id' => $tokenId]);
        $secret = $tokStmt->fetchColumn();
        if ($secret === false) {
            throw new InvalidArgumentException('Nie znaleziono wybranego klucza 2FA.');
        }

        $accStmt = $this->pdo->prepare('SELECT id FROM mail_accounts WHERE id = :id');
        $accStmt->execute([':id' => $accountId]);
        if ($accStmt->fetchColumn() === false) {
            throw new InvalidArgumentException('Nie znaleziono wybranego konta IMAP.');
        }

        $upd = $this->pdo->prepare(
            "UPDATE mail_accounts
             SET mfa_mode = 'totp_secret', totp_secret = :sec, mfa_required_alert = 0
             WHERE id = :aid"
        );
        $upd->execute([':sec' => (string) $secret, ':aid' => $accountId]);
    }

    /**
     * @return list<array{id: int, account_name: string, username: string}>
     */
    public function listAccounts(): array
    {
        $rows = $this->pdo->query('SELECT id, account_name, username FROM mail_accounts ORDER BY id ASC')->fetchAll();
        $out = [];
        foreach ($rows as $r) {
            $out[] = [
                'id' => (int) $r['id'],
                'account_name' => (string) $r['account_name'],
                'username' => (string) $r['username'],
            ];
        }
        return $out;
    }

    /**
     * Zwraca klucze wraz z bieżącym kodem. Sekret NIE jest zwracany (bezpieczeństwo).
     *
     * @return list<array{id: int, issuer: string, label: string, digits: int, period: int, code: string, remaining: int}>
     */
    public function getAllWithLiveCodes(): array
    {
        $rows = $this->pdo->query('SELECT * FROM mfa_tokens ORDER BY issuer ASC, label ASC, id DESC')->fetchAll();
        $now = time();
        $result = [];

        foreach ($rows as $row) {
            $period = max(15, min(120, (int) $row['period']));
            $digits = in_array((int) $row['digits'], [6, 8], true) ? (int) $row['digits'] : 6;

            try {
                $code = TotpService::generateCode((string) $row['secret'], $now, $period, $digits);
            } catch (InvalidArgumentException) {
                $code = str_repeat('-', $digits);
            }

            $result[] = [
                'id' => (int) $row['id'],
                'issuer' => (string) $row['issuer'],
                'label' => (string) $row['label'],
                'digits' => $digits,
                'period' => $period,
                'code' => $code,
                'remaining' => TotpService::getRemainingSeconds($now, $period),
            ];
        }

        return $result;
    }

    /**
     * Formatuje kod do czytelnej postaci: 123 456 (6 cyfr) lub 1234 5678 (8 cyfr).
     */
    public static function formatCode(string $code): string
    {
        $half = strlen($code) === 8 ? 4 : 3;
        return substr($code, 0, $half) . ' ' . substr($code, $half);
    }

    private static function normalizeSecret(string $secret): string
    {
        return strtoupper(preg_replace('/[^A-Za-z2-7]/', '', $secret) ?? '');
    }

    /**
     * @param array<string, mixed> $params
     */
    private static function stringParam(array $params, string $key, string $default = ''): string
    {
        $value = $params[$key] ?? $default;
        return is_string($value) ? $value : $default;
    }
}
