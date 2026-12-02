<?php

declare(strict_types=1);

namespace App;

final class DmarcReportDTO
{
    public function __construct(
        public readonly ?int $id,
        public readonly string $reportDate,
        public readonly int $beginTs,
        public readonly int $endTs,
        public readonly string $orgName,
        public readonly string $reportId,
        public readonly string $dateRange,
        public readonly string $domain,
        public readonly string $policyP,
        public readonly string $policySp,
        public readonly string $adkim,
        public readonly string $aspf,
        public readonly int $pct,
        public readonly array $records,
        public readonly int $totalMessages,
        public readonly int $passedMessages,
        public readonly int $failedMessages,
        public readonly bool $hasArcWarnings,
    ) {}

    public string $securityStatus {
        get {
            if ($this->failedMessages > 0) {
                return 'CRITICAL';
            }
            if ($this->hasArcWarnings) {
                return 'WARNING_INFO';
            }
            return 'SECURE';
        }
    }

    public string $policyEvaluation {
        get => match ($this->policyP) {
            'reject' => 'Maksymalna ochrona przed spoofingiem (p=reject)',
            'quarantine' => 'Średnia ochrona – podejrzane trafiają do spamu (p=quarantine)',
            default => 'Tryb monitorowania – brak blokady fałszywych maili (p=none)',
        };
    }
}
