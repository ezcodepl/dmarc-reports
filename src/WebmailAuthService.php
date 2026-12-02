<?php

declare(strict_types=1);

namespace App;

use DOMDocument;
use DOMElement;
use DOMXPath;
use RuntimeException;

/**
 * Obsługuje dwuetapowe logowanie do Webmaila Roundcube (np. https://webmail.twojadomena.pl/?_task=login)
 * z poziomu serwera aplikacji, aby autoryzować jego adres IP dla IMAP na 24h.
 */
final class WebmailAuthService
{
    private const USER_AGENT = 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';

    /**
     * Krok 1: Pobiera stronę logowania Roundcube, wysyła login i hasło.
     * Jeśli wymagane jest 2FA, zapisuje sesję ciasteczek i zwraca dane do kroku 2.
     *
     * @return array{
     *   status: 'authenticated'|'needs_2fa'|'error',
     *   message: string,
     *   session_id?: string,
     *   generated_code?: string,
     *   remaining_seconds?: int,
     *   has_totp_secret?: bool
     * }
     */
    public function startLogin(string $webmailUrl, string $username, string $password, string $totpSecret = ''): array
    {
        $baseUrl = $this->normalizeBaseUrl($webmailUrl);
        $username = trim($username);

        if ($baseUrl === '') {
            return ['status' => 'error', 'message' => 'Podaj adres URL Webmaila (np. https://webmail.twojadomena.pl).'];
        }

        if ($username === '' || $password === '') {
            return ['status' => 'error', 'message' => 'Podaj adres e-mail oraz hasło do logowania w Webmailu.'];
        }

        $sessionId = bin2hex(random_bytes(16));
        $cookieFile = $this->cookiePath($sessionId);
        $stateFile = $this->statePath($sessionId);

        try {
            $init = $this->httpRequest('GET', $baseUrl . '/', $cookieFile);
            $token = $this->extractRoundcubeToken($init['body']);
            if ($token === '') {
                $this->cleanupSession($sessionId);
                return ['status' => 'error', 'message' => 'Nie udało się pobrać tokenu logowania ze strony Webmaila (' . $baseUrl . ').'];
            }

            $postFields = [
                '_token' => $token,
                '_task' => 'login',
                '_action' => 'login',
                '_timezone' => 'Europe/Warsaw',
                '_url' => '',
                '_user' => $username,
                '_pass' => $password,
            ];

            $loginRes = $this->httpRequest('POST', $baseUrl . '/?_task=login', $cookieFile, $postFields, $init['effective_url']);
            $body = $loginRes['body'];
            $effectiveUrl = $loginRes['effective_url'];

            if ($this->isAuthenticatedResponse($body, $effectiveUrl)) {
                $this->cleanupSession($sessionId);
                return [
                    'status' => 'authenticated',
                    'message' => 'Zalogowano do Webmaila! Adres IP serwera został autoryzowany na 24 godziny.',
                ];
            }

            $twoFaForm = $this->extractTwoFactorForm($body, $effectiveUrl);
            if ($twoFaForm !== null) {
                $cleanSecret = strtoupper(preg_replace('/\s+/', '', $totpSecret) ?? '');
                $generatedCode = '';
                $remaining = 0;
                if ($cleanSecret !== '') {
                    try {
                        $generatedCode = TotpService::generateCode($cleanSecret);
                        $remaining = TotpService::getRemainingSeconds();
                    } catch (\Throwable) {
                        $generatedCode = '';
                    }
                }

                $state = [
                    'webmail_url' => $baseUrl,
                    'form_action' => $twoFaForm['action'],
                    'form_method' => $twoFaForm['method'],
                    'hidden_inputs' => $twoFaForm['hidden_inputs'],
                    'code_field' => $twoFaForm['code_field'],
                    'totp_secret' => $cleanSecret,
                ];
                file_put_contents($stateFile, json_encode($state, JSON_UNESCAPED_UNICODE));

                return [
                    'status' => 'needs_2fa',
                    'session_id' => $sessionId,
                    'generated_code' => $generatedCode,
                    'remaining_seconds' => $remaining,
                    'has_totp_secret' => $cleanSecret !== '',
                    'message' => 'Webmail wymaga podania jednorazowego kodu 2FA.',
                ];
            }

            $errMsg = $this->extractRoundcubeError($body);
            if ($errMsg === '') {
                $diag = $this->summarizeHtmlForDebug($body, $effectiveUrl);
                $errMsg = 'Logowanie do Webmaila nie powiodło się (HTTP ' . $loginRes['http_code'] . '). ' . $diag;
            }
            $this->cleanupSession($sessionId);
            return ['status' => 'error', 'message' => $errMsg];
        } catch (\Throwable $e) {
            $this->cleanupSession($sessionId);
            return ['status' => 'error', 'message' => 'Błąd połączenia z Webmailem: ' . $e->getMessage()];
        }
    }

    /**
     * Krok 2: Wysyła kod 2FA w ramach zapisanej sesji Webmaila.
     *
     * @return array{
     *   status: 'authenticated'|'error',
     *   message: string,
     *   can_retry_2fa?: bool
     * }
     */
    public function submitTwoFactor(string $sessionId, string $code): array
    {
        if (!preg_match('/^[a-f0-9]{32}$/', $sessionId)) {
            return ['status' => 'error', 'message' => 'Nieprawidłowy identyfikator sesji Webmaila.'];
        }

        $cookieFile = $this->cookiePath($sessionId);
        $stateFile = $this->statePath($sessionId);
        if (!is_file($stateFile) || !is_file($cookieFile)) {
            return ['status' => 'error', 'message' => 'Sesja logowania wygasła. Rozpocznij logowanie ponownie.'];
        }

        $rawState = file_get_contents($stateFile);
        $state = is_string($rawState) ? json_decode($rawState, true) : null;
        if (!is_array($state)) {
            $this->cleanupSession($sessionId);
            return ['status' => 'error', 'message' => 'Uszkodzony stan sesji Webmaila. Spróbuj ponownie.'];
        }

        $cleanCode = preg_replace('/\s+/', '', trim($code)) ?? '';
        if ($cleanCode === '') {
            return ['status' => 'error', 'can_retry_2fa' => true, 'message' => 'Wpisz kod 2FA przed wysłaniem.'];
        }

        try {
            $fields = is_array($state['hidden_inputs'] ?? null) ? $state['hidden_inputs'] : [];
            $codeField = (string) ($state['code_field'] ?? '_code');
            $fields[$codeField] = $cleanCode;

            $method = strtoupper((string) ($state['form_method'] ?? 'POST'));
            $action = (string) ($state['form_action'] ?? $state['webmail_url']);

            $res = $this->httpRequest($method, $action, $cookieFile, $fields, (string) $state['webmail_url']);
            $body = $res['body'];
            $effectiveUrl = $res['effective_url'];

            if ($this->isAuthenticatedResponse($body, $effectiveUrl)) {
                $this->cleanupSession($sessionId);
                return [
                    'status' => 'authenticated',
                    'message' => 'Zalogowano pomyślnie przez 2FA! Adres IP serwera został autoryzowany na 24 godziny.',
                ];
            }

            // Jeśli serwer ponownie pokazał formularz 2FA (np. zły kod), odśwież ukryte pola w stanie
            $retryForm = $this->extractTwoFactorForm($body, $effectiveUrl);
            $errMsg = $this->extractRoundcubeError($body) ?: 'Kod 2FA został odrzucony przez Webmail.';
            if ($retryForm !== null) {
                $state['form_action'] = $retryForm['action'];
                $state['form_method'] = $retryForm['method'];
                $state['hidden_inputs'] = $retryForm['hidden_inputs'];
                $state['code_field'] = $retryForm['code_field'];
                file_put_contents($stateFile, json_encode($state, JSON_UNESCAPED_UNICODE));

                return [
                    'status' => 'error',
                    'can_retry_2fa' => true,
                    'message' => $errMsg,
                ];
            }

            $this->cleanupSession($sessionId);
            return ['status' => 'error', 'message' => $errMsg];
        } catch (\Throwable $e) {
            $this->cleanupSession($sessionId);
            return ['status' => 'error', 'message' => 'Błąd wysyłania kodu 2FA: ' . $e->getMessage()];
        }
    }

    private function normalizeBaseUrl(string $url): string
    {
        $trimmed = trim($url);
        if ($trimmed === '') {
            return '';
        }
        if (!preg_match('#^https?://#i', $trimmed)) {
            $trimmed = 'https://' . $trimmed;
        }
        $parts = parse_url($trimmed);
        if (is_array($parts) && isset($parts['host'])) {
            $scheme = $parts['scheme'] ?? 'https';
            $port = isset($parts['port']) ? ':' . $parts['port'] : '';
            $path = rtrim((string) ($parts['path'] ?? ''), '/');
            if ($path === '/index.php') {
                $path = '';
            }
            return "{$scheme}://{$parts['host']}{$port}{$path}";
        }
        return rtrim($trimmed, '/');
    }

    private function cookiePath(string $sessionId): string
    {
        return sys_get_temp_dir() . '/dmarc_wm_' . $sessionId . '.cookies';
    }

    private function statePath(string $sessionId): string
    {
        return sys_get_temp_dir() . '/dmarc_wm_' . $sessionId . '.json';
    }

    private function cleanupSession(string $sessionId): void
    {
        @unlink($this->cookiePath($sessionId));
        @unlink($this->statePath($sessionId));
    }

    /**
     * @param array<string, string> $fields
     * @return array{body: string, effective_url: string, http_code: int}
     */
    private function httpRequest(string $method, string $url, string $cookieFile, array $fields = [], string $referer = ''): array
    {
        $ch = curl_init();
        if ($ch === false) {
            throw new RuntimeException('Nie udało się zainicjalizować klienta cURL.');
        }

        $opts = [
            CURLOPT_URL => $url,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_FOLLOWLOCATION => true,
            CURLOPT_MAXREDIRS => 8,
            CURLOPT_CONNECTTIMEOUT => 15,
            CURLOPT_TIMEOUT => 25,
            CURLOPT_COOKIEJAR => $cookieFile,
            CURLOPT_COOKIEFILE => $cookieFile,
            CURLOPT_USERAGENT => self::USER_AGENT,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
        ];

        if ($referer !== '') {
            $opts[CURLOPT_REFERER] = $referer;
        }

        if (strtoupper($method) === 'POST') {
            $opts[CURLOPT_POST] = true;
            $opts[CURLOPT_POSTFIELDS] = http_build_query($fields);
        } elseif ($fields !== []) {
            $sep = str_contains($url, '?') ? '&' : '?';
            $opts[CURLOPT_URL] = $url . $sep . http_build_query($fields);
        }

        curl_setopt_array($ch, $opts);
        $body = curl_exec($ch);
        if ($body === false) {
            $err = curl_error($ch);
            throw new RuntimeException($err !== '' ? $err : 'Błąd połączenia HTTP.');
        }

        $effectiveUrl = (string) curl_getinfo($ch, CURLINFO_EFFECTIVE_URL);
        $httpCode = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);

        return [
            'body' => (string) $body,
            'effective_url' => $effectiveUrl !== '' ? $effectiveUrl : $url,
            'http_code' => $httpCode,
        ];
    }

    private function extractRoundcubeToken(string $html): string
    {
        if (preg_match('/name=["\']_token["\'][^>]*value=["\']([^"\']+)["\']/i', $html, $m)) {
            return $m[1];
        }
        if (preg_match('/value=["\']([^"\']+)["\'][^>]*name=["\']_token["\']/i', $html, $m)) {
            return $m[1];
        }
        return '';
    }

    private function isAuthenticatedResponse(string $html, string $effectiveUrl): bool
    {
        if (str_contains($effectiveUrl, '_task=mail')) {
            return true;
        }
        if (preg_match('/_task=logout|action=logout|"task":"mail"/i', $html)) {
            return true;
        }
        return false;
    }

    /**
     * Wykrywa formularz drugiego składnika (2FA) w odpowiedzi HTML po wysłaniu loginu i hasła.
     *
     * @return array{action: string, method: string, hidden_inputs: array<string, string>, code_field: string}|null
     */
    private function extractTwoFactorForm(string $html, string $baseUrl): ?array
    {
        // Wtyczka twofactor_gauthenticator (używana przez cyber_Folks) podmienia formularz po stronie JS
        if (str_contains($html, 'twofactor_gauthenticator_form.js') || str_contains($html, '_code_2FA')) {
            $token = $this->extractRoundcubeToken($html);
            return [
                'action' => $this->resolveUrl($baseUrl, '/'),
                'method' => 'POST',
                'hidden_inputs' => [
                    '_token' => $token,
                    '_task' => 'mail',
                    '_action' => '',
                ],
                'code_field' => '_code_2FA',
            ];
        }

        $dom = new DOMDocument();
        @$dom->loadHTML('<?xml encoding="utf-8" ?>' . $html);
        $xpath = new DOMXPath($dom);
        $forms = $xpath->query('//form');
        if ($forms === false) {
            return null;
        }

        foreach ($forms as $form) {
            if (!$form instanceof DOMElement) {
                continue;
            }

            $inputs = $xpath->query('.//input', $form);
            if ($inputs === false) {
                continue;
            }

            $hiddenInputs = [];
            $hasUserOrPass = false;
            $preferredCodeField = null;
            $fallbackCodeField = null;

            foreach ($inputs as $input) {
                if (!$input instanceof DOMElement) {
                    continue;
                }
                $name = trim($input->getAttribute('name'));
                if ($name === '') {
                    continue;
                }
                $type = strtolower(trim($input->getAttribute('type') ?: 'text'));

                if ($type === 'hidden') {
                    $hiddenInputs[$name] = $input->getAttribute('value');
                    continue;
                }

                if ($name === '_user' || $name === '_pass') {
                    $hasUserOrPass = true;
                    continue;
                }

                if (in_array($type, ['text', 'tel', 'number', 'password'], true)) {
                    if (preg_match('/code|otp|totp|2fa|twofactor|tfa|pin|token/i', $name . ' ' . $input->getAttribute('id'))) {
                        $preferredCodeField = $name;
                    } elseif ($fallbackCodeField === null) {
                        $fallbackCodeField = $name;
                    }
                }
            }

            if ($hasUserOrPass && $preferredCodeField === null) {
                continue;
            }

            $codeField = $preferredCodeField ?? $fallbackCodeField;
            if ($codeField !== null) {
                $rawAction = trim($form->getAttribute('action'));
                $action = $this->resolveUrl($baseUrl, $rawAction);
                $method = strtoupper(trim($form->getAttribute('method') ?: 'POST'));

                return [
                    'action' => $action,
                    'method' => $method,
                    'hidden_inputs' => $hiddenInputs,
                    'code_field' => $codeField,
                ];
            }
        }

        return null;
    }

    private function resolveUrl(string $baseUrl, string $relative): string
    {
        if ($relative === '') {
            return $baseUrl;
        }
        if (preg_match('#^https?://#i', $relative)) {
            return $relative;
        }
        $parts = parse_url($baseUrl);
        $scheme = $parts['scheme'] ?? 'https';
        $host = $parts['host'] ?? '';
        $port = isset($parts['port']) ? ':' . $parts['port'] : '';
        $origin = "{$scheme}://{$host}{$port}";

        if (str_starts_with($relative, '/')) {
            return $origin . $relative;
        }
        if (str_starts_with($relative, '?')) {
            $path = $parts['path'] ?? '/';
            return $origin . $path . $relative;
        }
        return $origin . '/' . ltrim($relative, '/');
    }

    private function extractRoundcubeError(string $html): string
    {
        if (preg_match('/rcmail\.display_message\(\s*("(?:[^"\\\\]|\\\\.)*")\s*,\s*["\']error["\']/i', $html, $m)) {
            $decoded = json_decode($m[1]);
            if (is_string($decoded) && trim($decoded) !== '') {
                return trim($decoded);
            }
        }
        if (preg_match('/<div[^>]+id=["\']messagestack["\'][^>]*>(.*?)<\/div>/is', $html, $m)) {
            $text = trim(preg_replace('/\s+/', ' ', strip_tags($m[1])) ?? '');
            if ($text !== '') {
                return $text;
            }
        }
        if (preg_match('/"message"\s*:\s*"([^"]+)"/i', $html, $m)) {
            $decoded = json_decode('"' . $m[1] . '"');
            if (is_string($decoded) && trim($decoded) !== '') {
                return trim($decoded);
            }
        }
        return '';
    }

    private function summarizeHtmlForDebug(string $html, string $effectiveUrl): string
    {
        $title = '';
        if (preg_match('/<title[^>]*>(.*?)<\/title>/is', $html, $m)) {
            $title = trim(preg_replace('/\s+/', ' ', strip_tags($m[1])) ?? '');
        }
        $inputNames = [];
        if (preg_match_all('/<input[^>]+name=["\']([^"\']+)["\']/i', $html, $matches)) {
            $inputNames = array_values(array_unique($matches[1]));
        }
        $inputsStr = $inputNames !== [] ? implode(', ', array_slice($inputNames, 0, 12)) : 'brak';
        return "URL: {$effectiveUrl} | Tytuł: {$title} | Pola: {$inputsStr}";
    }

    /**
     * Pobiera aktualne publiczne IP wychodzące serwera (z krótkim cache w /tmp).
     */
    public static function getCurrentPublicIp(int $cacheTtlSeconds = 300): string
    {
        $cacheFile = sys_get_temp_dir() . '/dmarc_wm_public_ip.json';
        if ($cacheTtlSeconds > 0 && is_file($cacheFile)) {
            $raw = @file_get_contents($cacheFile);
            $data = is_string($raw) ? json_decode($raw, true) : null;
            if (is_array($data) && isset($data['ip'], $data['ts']) && (time() - (int) $data['ts']) < $cacheTtlSeconds) {
                return (string) $data['ip'];
            }
        }

        $ch = curl_init('https://api.ipify.org');
        if ($ch === false) {
            return '';
        }
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_CONNECTTIMEOUT => 2,
            CURLOPT_TIMEOUT => 2,
            CURLOPT_USERAGENT => self::USER_AGENT,
        ]);
        $res = curl_exec($ch);
        $ip = is_string($res) ? trim($res) : '';
        if (filter_var($ip, FILTER_VALIDATE_IP) === false) {
            return '';
        }

        @file_put_contents($cacheFile, json_encode(['ip' => $ip, 'ts' => time()]));
        return $ip;
    }

    /**
     * Sprawdza, czy dla danego konta istnieje ważna (<24h) autoryzacja Webmaila dla bieżącego IP.
     *
     * @param array<string, mixed> $account
     * @param array<string, string> $appSettings
     */
    public static function isWebmailAuthValid(array $account, array $appSettings, string $currentPublicIp = ''): bool
    {
        $accId = (int) ($account['id'] ?? 0);
        if ($accId <= 0) {
            return false;
        }

        if ((int) ($account['mfa_required_alert'] ?? 0) === 1) {
            return false;
        }

        if (str_contains((string) ($account['last_sync_status'] ?? ''), 'AUTHENTICATIONFAILED')) {
            return false;
        }

        $authAt = (int) ($appSettings['webmail_auth_at_' . $accId] ?? 0);
        if ($authAt <= 0 || (time() - $authAt) >= 86400) {
            return false;
        }

        $authIp = trim((string) ($appSettings['webmail_auth_ip_' . $accId] ?? ''));
        if ($authIp !== '' && $currentPublicIp !== '' && $authIp !== $currentPublicIp) {
            return false;
        }

        return true;
    }
}
