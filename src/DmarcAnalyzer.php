<?php

declare(strict_types=1);

namespace App;

use PDO;
use RuntimeException;
use SimpleXMLElement;
use ZipArchive;

final class DmarcAnalyzer
{
    private IpIntelligenceService $ipIntel;
    private NotificationService $notifier;

    public function __construct(private readonly PDO $pdo)
    {
        $this->ipIntel = new IpIntelligenceService($pdo);
        $this->notifier = new NotificationService($pdo);
    }

    /**
     * @return array{imported: int, duplicates: int, errors: string[], last_report_id: ?int}
     */
    public function importUploadedFiles(array $filesInput): array
    {
        $imported = 0;
        $duplicates = 0;
        $errors = [];
        $lastReportId = null;

        $count = is_array($filesInput['name'] ?? null) ? count($filesInput['name']) : 0;

        for ($i = 0; $i < $count; $i++) {
            $errCode = $filesInput['error'][$i] ?? UPLOAD_ERR_NO_FILE;
            $origName = (string) ($filesInput['name'][$i] ?? 'plik');
            $tmpName = (string) ($filesInput['tmp_name'][$i] ?? '');

            if ($errCode === UPLOAD_ERR_NO_FILE) {
                continue;
            }
            if ($errCode !== UPLOAD_ERR_OK) {
                $errors[] = "Błąd przesyłania pliku '{$origName}' (kod: {$errCode}).";
                continue;
            }

            try {
                $res = $this->importFromFilePath($tmpName, $origName);
                $imported += $res['imported'];
                $duplicates += $res['duplicates'];
                if ($res['last_report_id'] !== null) {
                    $lastReportId = $res['last_report_id'];
                }
            } catch (RuntimeException $e) {
                $errors[] = "{$origName}: " . $e->getMessage();
            }
        }

        return [
            'imported' => $imported,
            'duplicates' => $duplicates,
            'errors' => $errors,
            'last_report_id' => $lastReportId,
        ];
    }

    /**
     * @return array{imported: int, duplicates: int, last_report_id: ?int}
     */
    public function importFromFilePath(string $filePath, string $originalName): array
    {
        $xmlContents = $this->extractXmlPayloads($filePath, $originalName);
        $imported = 0;
        $duplicates = 0;
        $lastReportId = null;

        foreach ($xmlContents as $xmlString) {
            $dto = $this->parseXmlReport($xmlString);
            $savedId = $this->saveReportToDatabase($dto);
            if ($savedId === null) {
                $duplicates++;
            } else {
                $imported++;
                $lastReportId = $savedId;
                // Wyślij alert mailowy, jeśli raport zawiera problemy
                $this->notifier->notifyIfReportHasIssues($dto);
            }
        }

        return [
            'imported' => $imported,
            'duplicates' => $duplicates,
            'last_report_id' => $lastReportId,
        ];
    }

    /**
     * @return array{imported: int, duplicates: int, last_report_id: ?int}
     */
    public function importFromBinaryContent(string $binaryData, string $filename): array
    {
        $tmpFile = tempnam(sys_get_temp_dir(), 'dmarc_imap_');
        if ($tmpFile === false) {
            throw new RuntimeException('Nie można utworzyć pliku tymczasowego dla załącznika.');
        }

        try {
            file_put_contents($tmpFile, $binaryData);
            return $this->importFromFilePath($tmpFile, $filename);
        } finally {
            @unlink($tmpFile);
        }
    }

    /**
     * @return string[]
     */
    private function extractXmlPayloads(string $tmpPath, string $originalName): array
    {
        $extension = strtolower(pathinfo($originalName, PATHINFO_EXTENSION));
        return match ($extension) {
            'zip' => $this->extractFromZip($tmpPath),
            'gz' => [$this->extractFromGzip($tmpPath)],
            'xml' => [file_get_contents($tmpPath) ?: throw new RuntimeException('Nie można odczytać pliku XML.')],
            default => throw new RuntimeException("Nieobsługiwany format: .{$extension} (dozwolone: .zip, .gz, .xml)."),
        };
    }

    /**
     * @return string[]
     */
    private function extractFromZip(string $zipPath): array
    {
        $zip = new ZipArchive();
        if ($zip->open($zipPath) !== true) {
            throw new RuntimeException('Uszkodzone archiwum ZIP.');
        }

        $extractedXmls = [];
        for ($i = 0; $i < $zip->numFiles; $i++) {
            $stat = $zip->statIndex($i);
            if ($stat === false) {
                continue;
            }

            $entryName = $stat['name'];
            if (str_ends_with($entryName, '/') || str_contains($entryName, '..')) {
                continue;
            }

            $ext = strtolower(pathinfo($entryName, PATHINFO_EXTENSION));
            $content = $zip->getFromIndex($i);

            if ($content === false) {
                continue;
            }

            if ($ext === 'xml') {
                $extractedXmls[] = $content;
            } elseif ($ext === 'gz') {
                $decoded = @gzdecode($content);
                if ($decoded !== false) {
                    $extractedXmls[] = $decoded;
                }
            }
        }

        $zip->close();

        if ($extractedXmls === []) {
            throw new RuntimeException('Archiwum ZIP nie zawiera plików .xml ani .xml.gz.');
        }

        return $extractedXmls;
    }

    private function extractFromGzip(string $gzPath): string
    {
        $raw = file_get_contents($gzPath);
        if ($raw === false) {
            throw new RuntimeException('Błąd odczytu pliku GZIP.');
        }
        $decoded = @gzdecode($raw);
        if ($decoded === false) {
            throw new RuntimeException('Nie udało się rozpakować pliku GZIP.');
        }
        return $decoded;
    }

    public function parseXmlReport(string $xmlString): DmarcReportDTO
    {
        libxml_use_internal_errors(true);
        $xml = simplexml_load_string($xmlString, SimpleXMLElement::class, LIBXML_NONET | LIBXML_NOCDATA);

        if ($xml === false) {
            throw new RuntimeException('Nieprawidłowa struktura XML raportu DMARC.');
        }

        $orgName = (string) ($xml->report_metadata->org_name ?? 'Nieznany dostawca');
        $reportId = (string) ($xml->report_metadata->report_id ?? 'Brak ID');
        $begin = (int) ($xml->report_metadata->date_range->begin ?? 0);
        $end = (int) ($xml->report_metadata->date_range->end ?? 0);

        $reportDate = $begin > 0 ? gmdate('Y-m-d', $begin) : gmdate('Y-m-d');
        $dateRange = ($begin > 0 && $end > 0)
            ? gmdate('Y-m-d H:i', $begin) . ' — ' . gmdate('Y-m-d H:i', $end) . ' UTC'
            : 'Brak zakresu dat';

        $domain = (string) ($xml->policy_published->domain ?? 'Nieznana domena');
        $policyP = (string) ($xml->policy_published->p ?? 'none');
        $policySp = (string) ($xml->policy_published->sp ?? $policyP);
        $adkim = (string) ($xml->policy_published->adkim ?? 'r');
        $aspf = (string) ($xml->policy_published->aspf ?? 'r');
        $pct = (int) ($xml->policy_published->pct ?? 100);

        $records = [];
        $totalMessages = 0;
        $passedMessages = 0;
        $failedMessages = 0;
        $hasArcWarnings = false;

        foreach ($xml->record as $record) {
            $ip = (string) ($record->row->source_ip ?? '0.0.0.0');
            $count = (int) ($record->row->count ?? 1);
            $disposition = (string) ($record->row->policy_evaluated->disposition ?? 'none');
            $dkimEval = (string) ($record->row->policy_evaluated->dkim ?? 'fail');
            $spfEval = (string) ($record->row->policy_evaluated->spf ?? 'fail');
            $headerFrom = (string) ($record->identifiers->header_from ?? $domain);

            $reasons = [];
            $arcFail = false;

            if (isset($record->row->policy_evaluated->reason)) {
                foreach ($record->row->policy_evaluated->reason as $reason) {
                    $type = (string) ($reason->type ?? '');
                    $comment = (string) ($reason->comment ?? '');
                    $reasons[] = trim("$type: $comment", ': ');
                    if (stripos($comment, 'arc=fail') !== false) {
                        $arcFail = true;
                        $hasArcWarnings = true;
                    }
                }
            }

            $authDkimDomain = (string) ($record->auth_results->dkim->domain ?? '-');
            $authDkimResult = (string) ($record->auth_results->dkim->result ?? $dkimEval);
            $authSpfDomain = (string) ($record->auth_results->spf->domain ?? '-');
            $authSpfResult = (string) ($record->auth_results->spf->result ?? $spfEval);

            $isDmarcPass = ($dkimEval === 'pass' || $spfEval === 'pass');

            $totalMessages += $count;
            if ($isDmarcPass) {
                $passedMessages += $count;
            } else {
                $failedMessages += $count;
            }

            $geo = $this->ipIntel->resolveCountry($ip);

            $records[] = [
                'ip' => $ip,
                'hostname' => @gethostbyaddr($ip) ?: $ip,
                'country_code' => $geo['code'],
                'country_name' => $geo['name'],
                'count' => $count,
                'disposition' => $disposition,
                'dkim' => $dkimEval,
                'spf' => $spfEval,
                'header_from' => $headerFrom,
                'auth_dkim_domain' => $authDkimDomain,
                'auth_dkim_result' => $authDkimResult,
                'auth_spf_domain' => $authSpfDomain,
                'auth_spf_result' => $authSpfResult,
                'reasons' => $reasons,
                'arc_fail' => $arcFail,
                'is_pass' => $isDmarcPass,
                'verdict' => $this->buildRecordVerdict($ip, $count, $spfEval, $dkimEval, $disposition, $arcFail),
            ];
        }

        return new DmarcReportDTO(
            id: null,
            reportDate: $reportDate,
            beginTs: $begin,
            endTs: $end,
            orgName: $orgName,
            reportId: $reportId,
            dateRange: $dateRange,
            domain: $domain,
            policyP: $policyP,
            policySp: $policySp,
            adkim: $adkim,
            aspf: $aspf,
            pct: $pct,
            records: $records,
            totalMessages: $totalMessages,
            passedMessages: $passedMessages,
            failedMessages: $failedMessages,
            hasArcWarnings: $hasArcWarnings,
        );
    }

    private function saveReportToDatabase(DmarcReportDTO $dto): ?int
    {
        $hash = hash('sha256', "{$dto->orgName}|{$dto->domain}|{$dto->reportId}|{$dto->beginTs}|{$dto->endTs}");

        $check = $this->pdo->prepare('SELECT id FROM reports WHERE report_hash = :hash');
        $check->execute([':hash' => $hash]);
        if ($check->fetch() !== false) {
            return null;
        }

        $this->pdo->beginTransaction();
        try {
            $stmt = $this->pdo->prepare('
                INSERT INTO reports (
                    report_hash, report_date, begin_ts, end_ts, org_name, report_id, domain,
                    policy_p, policy_sp, adkim, aspf, pct,
                    total_messages, passed_messages, failed_messages, has_arc_warnings, security_status, created_at
                ) VALUES (
                    :hash, :rdate, :begin_ts, :end_ts, :org, :rid, :domain,
                    :pp, :psp, :adkim, :aspf, :pct,
                    :tot, :pass, :fail, :arc, :status, :created
                )
            ');
            $stmt->execute([
                ':hash' => $hash,
                ':rdate' => $dto->reportDate,
                ':begin_ts' => $dto->beginTs,
                ':end_ts' => $dto->endTs,
                ':org' => $dto->orgName,
                ':rid' => $dto->reportId,
                ':domain' => $dto->domain,
                ':pp' => $dto->policyP,
                ':psp' => $dto->policySp,
                ':adkim' => $dto->adkim,
                ':aspf' => $dto->aspf,
                ':pct' => $dto->pct,
                ':tot' => $dto->totalMessages,
                ':pass' => $dto->passedMessages,
                ':fail' => $dto->failedMessages,
                ':arc' => $dto->hasArcWarnings ? 1 : 0,
                ':status' => $dto->securityStatus,
                ':created' => gmdate('Y-m-d H:i:s'),
            ]);

            $reportDbId = (int) $this->pdo->lastInsertId();

            $recStmt = $this->pdo->prepare('
                INSERT INTO report_records (
                    report_db_id, source_ip, hostname, country_code, country_name, msg_count,
                    disposition, dkim_eval, spf_eval, header_from,
                    auth_dkim_domain, auth_dkim_result, auth_spf_domain, auth_spf_result,
                    reasons_json, arc_fail, is_pass, verdict_level, verdict_title, verdict_description
                ) VALUES (
                    :rdb, :ip, :host, :cc, :cname, :cnt,
                    :disp, :dkim, :spf, :hfrom,
                    :dk_dom, :dk_res, :spf_dom, :spf_res,
                    :reasons, :arc, :pass, :v_lvl, :v_title, :v_desc
                )
            ');

            foreach ($dto->records as $r) {
                $recStmt->execute([
                    ':rdb' => $reportDbId,
                    ':ip' => $r['ip'],
                    ':host' => $r['hostname'],
                    ':cc' => $r['country_code'],
                    ':cname' => $r['country_name'],
                    ':cnt' => $r['count'],
                    ':disp' => $r['disposition'],
                    ':dkim' => $r['dkim'],
                    ':spf' => $r['spf'],
                    ':hfrom' => $r['header_from'],
                    ':dk_dom' => $r['auth_dkim_domain'],
                    ':dk_res' => $r['auth_dkim_result'],
                    ':spf_dom' => $r['auth_spf_domain'],
                    ':spf_res' => $r['auth_spf_result'],
                    ':reasons' => json_encode($r['reasons'], JSON_UNESCAPED_UNICODE),
                    ':arc' => $r['arc_fail'] ? 1 : 0,
                    ':pass' => $r['is_pass'] ? 1 : 0,
                    ':v_lvl' => $r['verdict']['level'],
                    ':v_title' => $r['verdict']['title'],
                    ':v_desc' => $r['verdict']['description'],
                ]);
            }

            $this->pdo->commit();
            return $reportDbId;
        } catch (\Throwable $e) {
            if ($this->pdo->inTransaction()) {
                $this->pdo->rollBack();
            }
            throw new RuntimeException('Błąd zapisu raportu do bazy SQLite: ' . $e->getMessage());
        }
    }

    private function buildRecordVerdict(
        string $ip,
        int $count,
        string $spf,
        string $dkim,
        string $disposition,
        bool $arcFail
    ): array {
        if ($spf === 'pass' && $dkim === 'pass') {
            $note = "Wiadomości ({$count} szt.) z IP {$ip} przeszły pomyślnie zarówno SPF, jak i podpis DKIM. ";
            $note .= ($disposition === 'none')
                ? "Status disposition=none jest w pełni prawidłowy – wiadomość była autentyczna i nie podlegała odrzuceniu."
                : "Zastosowano akcję: {$disposition}.";

            if ($arcFail) {
                $note .= " Wykryto arc=fail (błąd łańcucha przekazywania pośredniego), jednak przy zaliczonym SPF i DKIM nie stanowi to problemu z konfiguracją DMARC.";
            }

            return ['level' => 'ok', 'title' => 'Autoryzowany nadawca (SPF + DKIM PASS)', 'description' => $note];
        }

        if ($spf === 'fail' && $dkim === 'fail') {
            return [
                'level' => 'danger',
                'title' => 'ALARM: Nieautoryzowane źródło / Próba spoofingu!',
                'description' => "Adres IP {$ip} próbował wysłać pocztę bez poprawnego SPF i DKIM. Akcja odbiorcy: {$disposition}. Zweryfikuj, czy to nieznany serwer lub atakujący.",
            ];
        }

        return [
            'level' => 'warn',
            'title' => 'Częściowa zgodność (Wymaga weryfikacji)',
            'description' => "Źródło {$ip} przeszło tylko jeden z mechanizmów (SPF: {$spf}, DKIM: {$dkim}). Może to oznaczać legalny system wysyłkowy (np. newsletter/CRM) z niepełną konfiguracją DNS.",
        ];
    }
}
