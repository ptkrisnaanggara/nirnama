<?php

declare(strict_types=1);

namespace Nirnama;

/** One detected identifier. Dumping or JSON-encoding it does not reveal the value. */
final class Finding implements \JsonSerializable
{
    /**
     * @param string $entity one of Nirnama::ENTITIES
     * @param int $start byte offset, as used by substr()
     * @param float $score heuristic confidence from 0 to 1, not a calibrated probability
     */
    public function __construct(
        public readonly string $entity,
        public readonly int $start,
        public readonly int $end,
        public readonly float $score,
        public readonly string $reason,
        #[\SensitiveParameter]
        public readonly string $value,
    ) {
    }

    /** Canonical form, equal for the same identifier in different notations. */
    public function normalized(): string
    {
        $canonical = match ($this->entity) {
            'PHONE' => Identifiers::normalizeMobile($this->value),
            'NPWP' => Identifiers::normalizeNpwp($this->value),
            'EMAIL' => strtolower($this->value),
            'PASSPORT' => strtoupper($this->value),
            'IP' => $this->value,
            default => null,
        };

        return $canonical ?? Identifiers::digits($this->value);
    }

    /** @return array<string, mixed> */
    public function jsonSerialize(): array
    {
        return [
            'entity' => $this->entity,
            'start' => $this->start,
            'end' => $this->end,
            'score' => $this->score,
            'reason' => $this->reason,
        ];
    }

    /** @return array<string, mixed> */
    public function __debugInfo(): array
    {
        return $this->jsonSerialize();
    }
}
