<?php

declare(strict_types=1);

namespace App;

use PDO;

final class ReportRepository
{
    public function __construct(private readonly PDO $pdo) {}

    /**
     * @return array<string, array<int, array<string, mixed>>>
     */
    public function getCalendarDaysGrouped(): array
    {
        $stmt = $this->pdo->query('
            SELECT id, report_date, org_name, report_id, domain, total_messages, passed_messages, failed_messages, security_status
            FROM reports
            ORDER BY report_date DESC, begin_ts DESC, id DESC
        ');

        $grouped = [];
        foreach ($stmt->fetchAll() as $row) {
            $date = (string) $row['report_date'];
            $grouped[$date][] = $row;
        }
        return $grouped;
    }

    public function getReportById(int $id): ?DmarcReportDTO
    {
        $stmt = $this->pdo->prepare('SELECT * FROM reports WHERE id = :id');
        $stmt->execute([':id' => $id]);
        $row = $stmt->fetch();

        if ($row === false) {
            return null;
        }

        $recStmt = $this->pdo->prepare('SELECT * FROM report_records WHERE report_db_id = :id ORDER BY msg_count DESC');
        $recStmt->execute([':id' => $id]);
        $records = [];

        foreach ($recStmt->fetchAll() as $r) {
            $records[] = [
                'ip' => $r['source_ip'],
                'hostname' => $r['hostname'],
                'country_code' => $r['country_code'],
                'country_name' => $r['country_name'],
                'count' => (int) $r['msg_count'],
                'disposition' => $r['disposition'],
                'dkim' => $r['dkim_eval'],
                'spf' => $r['spf_eval'],
                'header_from' => $r['header_from'],
                'auth_dkim_domain' => $r['auth_dkim_domain'],
                'auth_dkim_result' => $r['auth_dkim_result'],
                'auth_spf_domain' => $r['auth_spf_domain'],
                'auth_spf_result' => $r['auth_spf_result'],
                'reasons' => json_decode((string) $r['reasons_json'], true) ?: [],
                'arc_fail' => ((int) $r['arc_fail']) === 1,
                'is_pass' => ((int) $r['is_pass']) === 1,
                'verdict' => [
                    'level' => $r['verdict_level'],
                    'title' => $r['verdict_title'],
                    'description' => $r['verdict_description'],
                ],
            ];
        }

        $begin = (int) $row['begin_ts'];
        $end = (int) $row['end_ts'];
        $dateRange = ($begin > 0 && $end > 0)
            ? gmdate('Y-m-d H:i', $begin) . ' — ' . gmdate('Y-m-d H:i', $end) . ' UTC'
            : 'Brak zakresu dat';

        return new DmarcReportDTO(
            id: (int) $row['id'],
            reportDate: (string) $row['report_date'],
            beginTs: $begin,
            endTs: $end,
            orgName: (string) $row['org_name'],
            reportId: (string) $row['report_id'],
            dateRange: $dateRange,
            domain: (string) $row['domain'],
            policyP: (string) $row['policy_p'],
            policySp: (string) $row['policy_sp'],
            adkim: (string) $row['adkim'],
            aspf: (string) $row['aspf'],
            pct: (int) $row['pct'],
            records: $records,
            totalMessages: (int) $row['total_messages'],
            passedMessages: (int) $row['passed_messages'],
            failedMessages: (int) $row['failed_messages'],
            hasArcWarnings: ((int) $row['has_arc_warnings']) === 1,
        );
    }

    public function deleteDay(string $date): void
    {
        $stmt = $this->pdo->prepare('DELETE FROM reports WHERE report_date = :d');
        $stmt->execute([':d' => $date]);
    }

    public function deleteReport(int $id): void
    {
        $stmt = $this->pdo->prepare('DELETE FROM reports WHERE id = :id');
        $stmt->execute([':id' => $id]);
    }

    public function getAnalyticsData(string $range): array
    {
        $maxTs = (int) $this->pdo->query('SELECT COALESCE(MAX(begin_ts), 0) FROM reports')->fetchColumn();
        $anchorTs = $maxTs > 0 ? $maxTs : time();

        $days = match ($range) {
            '3d' => 3,
            '7d' => 7,
            '30d' => 30,
            default => null,
        };

        $whereSql = '';
        $params = [];
        if ($days !== null) {
            $cutoffDate = gmdate('Y-m-d', $anchorTs - ($days * 86400));
            $whereSql = 'WHERE r.report_date >= :cutoff';
            $params[':cutoff'] = $cutoffDate;
        }

        $kpiStmt = $this->pdo->prepare("
            SELECT
                COUNT(r.id) AS reports_count,
                COALESCE(SUM(r.total_messages), 0) AS total_messages,
                COALESCE(SUM(r.passed_messages), 0) AS passed_messages,
                COALESCE(SUM(r.failed_messages), 0) AS failed_messages,
                COUNT(DISTINCT r.domain) AS domains_count
            FROM reports r
            {$whereSql}
        ");
        $kpiStmt->execute($params);
        $kpi = $kpiStmt->fetch() ?: [
            'reports_count' => 0,
            'total_messages' => 0,
            'passed_messages' => 0,
            'failed_messages' => 0,
            'domains_count' => 0,
        ];

        $trendStmt = $this->pdo->prepare("
            SELECT
                r.report_date AS day,
                SUM(r.passed_messages) AS passed,
                SUM(r.failed_messages) AS failed,
                SUM(r.total_messages) AS total
            FROM reports r
            {$whereSql}
            GROUP BY r.report_date
            ORDER BY r.report_date ASC
        ");
        $trendStmt->execute($params);
        $dailyTrend = $trendStmt->fetchAll();

        $orgStmt = $this->pdo->prepare("
            SELECT
                r.org_name,
                SUM(r.total_messages) AS total
            FROM reports r
            {$whereSql}
            GROUP BY r.org_name
            ORDER BY total DESC
            LIMIT 8
        ");
        $orgStmt->execute($params);
        $topOrgs = $orgStmt->fetchAll();

        $countryStmt = $this->pdo->prepare("
            SELECT
                rec.country_code,
                rec.country_name,
                SUM(rec.msg_count) AS total_msgs,
                SUM(CASE WHEN rec.is_pass = 1 THEN rec.msg_count ELSE 0 END) AS passed_msgs,
                SUM(CASE WHEN rec.is_pass = 0 THEN rec.msg_count ELSE 0 END) AS failed_msgs
            FROM report_records rec
            INNER JOIN reports r ON r.id = rec.report_db_id
            {$whereSql}
            GROUP BY rec.country_code, rec.country_name
            ORDER BY total_msgs DESC
            LIMIT 10
        ");
        $countryStmt->execute($params);
        $countries = $countryStmt->fetchAll();

        $ipStmt = $this->pdo->prepare("
            SELECT
                rec.source_ip,
                MAX(rec.hostname) AS hostname,
                MAX(rec.country_code) AS country_code,
                MAX(rec.country_name) AS country_name,
                SUM(rec.msg_count) AS total_msgs,
                SUM(CASE WHEN rec.is_pass = 1 THEN rec.msg_count ELSE 0 END) AS passed_msgs,
                SUM(CASE WHEN rec.is_pass = 0 THEN rec.msg_count ELSE 0 END) AS failed_msgs,
                SUM(CASE WHEN rec.spf_eval = 'pass' THEN rec.msg_count ELSE 0 END) AS spf_pass_msgs,
                SUM(CASE WHEN rec.dkim_eval = 'pass' THEN rec.msg_count ELSE 0 END) AS dkim_pass_msgs,
                MAX(rec.arc_fail) AS has_arc_fail
            FROM report_records rec
            INNER JOIN reports r ON r.id = rec.report_db_id
            {$whereSql}
            GROUP BY rec.source_ip
            ORDER BY total_msgs DESC
            LIMIT 30
        ");
        $ipStmt->execute($params);
        $topIps = $ipStmt->fetchAll();

        return [
            'kpi' => $kpi,
            'daily_trend' => $dailyTrend,
            'top_orgs' => $topOrgs,
            'countries' => $countries,
            'top_ips' => $topIps,
        ];
    }
}
