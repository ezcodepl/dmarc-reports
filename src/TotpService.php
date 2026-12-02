<?php

declare(strict_types=1);

namespace App;

use InvalidArgumentException;

/**
 * Generator jednorazowych kodów TOTP (RFC 6238 / RFC 4226) w czystym PHP 8.5.
 * Obsługuje klucze Base32 (z kodu QR Google Authenticator / Authy / cyber_Folks)
 * oraz formatowanie hasła z doklejonym kodem MFA (np. haslo+123456).
 */
final class TotpService
{
    private const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

    /**
     * Dekoduje klucz sekretny w formacie Base32 do surowych bajtów.
     */
    public static function base32Decode(string $secret): string
    {
        $clean = strtoupper(preg_replace('/[^A-Za-z2-7]/', '', $secret) ?? '');
        if ($clean === '') {
            throw new InvalidArgumentException('Klucz sekretny TOTP (Base32) jest pusty lub zawiera nieprawidłowe znaki.');
        }

        $binaryString = '';
        $len = strlen($clean);
        for ($i = 0; $i < $len; $i++) {
            $pos = strpos(self::BASE32_ALPHABET, $clean[$i]);
            if ($pos === false) {
                throw new InvalidArgumentException("Nieprawidłowy znak Base32 w kluczu TOTP: {$clean[$i]}");
            }
            $binaryString .= str_pad(decbin($pos), 5, '0', STR_PAD_LEFT);
        }

        $bytes = '';
        foreach (str_split($binaryString, 8) as $chunk) {
            if (strlen($chunk) === 8) {
                $bytes .= chr((int) bindec($chunk));
            }
        }

        return $bytes;
    }

    /**
     * Generuje 6-cyfrowy kod TOTP dla podanego klucza Base32 i znacznika czasu.
     */
    public static function generateCode(string $base32Secret, ?int $timestamp = null, int $period = 30, int $digits = 6): string
    {
        $key = self::base32Decode($base32Secret);
        $ts = $timestamp ?? time();
        $counter = (int) floor($ts / $period);

        // 64-bit big-endian counter
        $binCounter = pack('N*', 0, $counter);
        $hash = hash_hmac('sha1', $binCounter, $key, true);

        $offset = ord($hash[19]) & 0x0F;
        $truncatedHash = (
            ((ord($hash[$offset]) & 0x7F) << 24) |
            ((ord($hash[$offset + 1]) & 0xFF) << 16) |
            ((ord($hash[$offset + 2]) & 0xFF) << 8) |
            (ord($hash[$offset + 3]) & 0xFF)
        );

        $modulo = 10 ** $digits;
        $otp = $truncatedHash % $modulo;

        return str_pad((string) $otp, $digits, '0', STR_PAD_LEFT);
    }

    /**
     * Zwraca liczbę sekund pozostałych do wygaśnięcia bieżącego 30-sekundowego okna TOTP.
     */
    public static function getRemainingSeconds(?int $timestamp = null, int $period = 30): int
    {
        $ts = $timestamp ?? time();
        return $period - ($ts % $period);
    }

    /**
     * Składa finalne hasło uwierzytelniające na podstawie skonfigurowanego trybu MFA dla konta.
     *
     * @param array<string, mixed> $account
     */
    public static function resolveAuthPassword(array $account): string
    {
        $basePassword = (string) ($account['password'] ?? '');
        $mfaMode = (string) ($account['mfa_mode'] ?? 'none');
        $format = (string) ($account['mfa_format'] ?? 'plus');

        $otpCode = '';
        if ($mfaMode === 'totp_secret') {
            $secret = trim((string) ($account['totp_secret'] ?? ''));
            if ($secret !== '') {
                $otpCode = self::generateCode($secret);
            }
        } elseif ($mfaMode === 'manual_24h') {
            $manualCode = trim((string) ($account['manual_mfa_code'] ?? ''));
            $expiresAt = (int) ($account['manual_mfa_expires_at'] ?? 0);
            if ($manualCode !== '' && ($expiresAt === 0 || $expiresAt > time())) {
                $otpCode = $manualCode;
            }
        }

        if ($otpCode === '') {
            return $basePassword;
        }

        return match ($format) {
            'colon' => $basePassword . ':' . $otpCode,
            'concat' => $basePassword . $otpCode,
            'only_code' => $otpCode,
            default => $basePassword . '+' . $otpCode,
        };
    }
}
