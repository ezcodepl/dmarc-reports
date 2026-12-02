<?php

declare(strict_types=1);

namespace App;

use PDO;

final class IpIntelligenceService
{
    public function __construct(private readonly PDO $pdo) {}

    /**
     * @return array{code: string, name: string}
     */
    public function resolveCountry(string $ip): array
    {
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false) {
            return ['code' => 'LAN', 'name' => 'Sieć prywatna / lokalna'];
        }

        $stmt = $this->pdo->prepare('SELECT country_code, country_name FROM ip_geo_cache WHERE ip = :ip');
        $stmt->execute([':ip' => $ip]);
        $cached = $stmt->fetch();

        if ($cached !== false) {
            return ['code' => $cached['country_code'], 'name' => $cached['country_name']];
        }

        $code = '??';
        $name = 'Nieznany';

        $ctx = stream_context_create([
            'http' => [
                'timeout' => 2.5,
                'ignore_errors' => true,
                'user_agent' => 'DMARC-Vision-PHP85/1.0',
            ],
        ]);

        $raw = @file_get_contents('http://ip-api.com/json/' . urlencode($ip) . '?fields=status,country,countryCode&lang=pl', false, $ctx);
        if ($raw !== false) {
            $data = json_decode($raw, true);
            if (is_array($data) && ($data['status'] ?? '') === 'success') {
                $code = (string) ($data['countryCode'] ?? '??');
                $name = (string) ($data['country'] ?? 'Nieznany');
            }
        }

        $ins = $this->pdo->prepare('
            INSERT OR REPLACE INTO ip_geo_cache (ip, country_code, country_name, updated_at)
            VALUES (:ip, :code, :name, :ts)
        ');
        $ins->execute([
            ':ip' => $ip,
            ':code' => $code,
            ':name' => $name,
            ':ts' => time(),
        ]);

        return ['code' => $code, 'name' => $name];
    }

    public static function countryFlag(string $code): string
    {
        $code = strtoupper(trim($code));
        if (strlen($code) !== 2 || !ctype_alpha($code)) {
            return '🌐';
        }
        $first = mb_chr(127397 + ord($code[0]));
        $second = mb_chr(127397 + ord($code[1]));
        return $first . $second;
    }

    /**
     * @return array{abuse: string, whois: string, virustotal: string}
     */
    public static function getOsintLinks(string $ip): array
    {
        $encoded = urlencode($ip);
        return [
            'abuse' => "https://www.abuseipdb.com/check/{$encoded}",
            'whois' => "https://who.is/whois-ip/ip-address/{$encoded}",
            'virustotal' => "https://www.virustotal.com/gui/ip-address/{$encoded}",
        ];
    }
}
