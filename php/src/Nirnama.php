<?php

declare(strict_types=1);

namespace Nirnama;

/** Detect and mask Indonesian personal identifiers. */
final class Nirnama
{
    public const DEFAULT_MIN_SCORE = 0.5;
    public const ENTITIES = [
        'NIK', 'KK', 'NPWP', 'NITKU', 'NIP', 'NISN', 'BPJS', 'PASSPORT', 'PHONE', 'EMAIL', 'CARD',
        'BANK_ACCOUNT', 'IP',
    ];
    public const MIN_KEY_BYTES = 16;

    private const CONTEXT_CHARS = 48;
    private const ID_LABELS = ['NIK', 'NPWP', 'NITKU'];
    private const MONEY_LABELS = ['CARD', 'BANK_ACCOUNT'];
    private const REGION_SCORE = ['subdistrict' => 0.75, 'district' => 0.65, 'province' => 0.4, 'unknown' => 0.1];
    private const LABELLED = ', label nearby';
    private const CONTRADICTED = ', label suggests another number';

    // Patterns work on bytes, so that text with invalid UTF-8 is still scanned.
    private const SEP = '(?:[ .\-]|\xC2\xA0|\xE2\x80[\x90-\x93])';
    private const START = '(?<![0-9])(?<![0-9][.,])';
    private const END = '(?![0-9])(?![.,][0-9])';
    private const PATTERNS = [
        'plain' => '/' . self::START . '(?:[0-9]{22}|[0-9]{18}|[0-9]{15,16}|[0-9]{13}|[0-9]{10,11})' . self::END . '/',
        'grouped' => '/' . self::START . '(?:[0-9]{4}(' . self::SEP . ')[0-9]{4}\1[0-9]{4}\1[0-9]{4}'
            . '|[0-9]{6}(' . self::SEP . ')[0-9]{6}\2[0-9]{4}'
            . '|[0-9]{2}(' . self::SEP . ')[0-9]{2}\3[0-9]{2}\3[0-9]{6}\3[0-9]{4}'
            . '|[0-9]{8}(' . self::SEP . ')[0-9]{6}\4[0-9]\4[0-9]{3})' . self::END . '/',
        'npwp' => '/' . self::START . '0?[0-9]{2}[. ][0-9]{3}[. ][0-9]{3}[. ][0-9]'
            . '(?:[\-. ]|\xE2\x80[\x90-\x93])[0-9]{3}[. ][0-9]{3}' . self::END . '/',
        'phone' => '/(?<![0-9])(?<![0-9][.,\-])(?:\(?\+?62\)?' . self::SEP . '?(?:\(0\)|0)?|0)?' . self::SEP
            . '?8[1-35-9](?:' . self::SEP . '?[0-9]){7,10}(?![0-9])(?![.,\-][0-9])/',
        'bank' => '/(?<![0-9])(?<![0-9][.,\-])[0-9](?:-?[0-9]){9,15}(?![0-9])(?![.,\-][0-9])/',
    ];
    private const PASSPORT = '/(?<![0-9A-Za-z])[A-Za-z]{1,2}[0-9]{6,7}(?![0-9A-Za-z])/';
    private const EMAIL = '/(?<![A-Za-z0-9._%+\-])[A-Za-z0-9._%+\-]{1,64}@'
        . '(?:[A-Za-z0-9\-]{1,63}\.){1,8}[A-Za-z]{2,24}(?![A-Za-z0-9])/';
    private const IMAGE_NAME = '/\.(?:png|jpe?g|gif|svg|webp)$/iD';
    private const IP = '/(?<![0-9A-Za-z.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![0-9A-Za-z])(?!\.[0-9])/';
    private const AMOUNT = '/(?:Rp|IDR)\.?(?: |\xC2\xA0)?$/iD';

    /**
     * Return non-overlapping findings, ordered by position.
     *
     * @param list<string>|null $entities the kinds to return; the default is all except IP
     * @param float $minScore lower it to about 0.3 when a miss costs more than a false alarm
     * @return list<Finding>
     */
    public static function detect(
        #[\SensitiveParameter] string $text,
        ?array $entities = null,
        float $minScore = self::DEFAULT_MIN_SCORE,
    ): array {
        if (!($minScore >= 0 && $minScore <= 1)) {
            throw new \InvalidArgumentException('minScore must be between 0 and 1');
        }
        // IP addresses fill most server logs, so they are reported only on request.
        $wanted = $entities ?? array_diff(self::ENTITIES, ['IP']);
        $withIp = in_array('IP', $wanted, true);
        if (array_diff($wanted, self::ENTITIES) !== []) {
            throw new \InvalidArgumentException('unknown entity; use ' . implode(', ', self::ENTITIES));
        }

        $ranked = array_filter(
            self::candidates($text),
            static fn (Finding $f): bool => $f->score >= $minScore && ($withIp || $f->entity !== 'IP'),
        );
        usort($ranked, static fn (Finding $a, Finding $b): int => $b->score <=> $a->score
            ?: self::length($b->value) <=> self::length($a->value)
            ?: $a->start <=> $b->start);
        $chosen = []; // kept sorted by start, so only neighbours can overlap
        foreach ($ranked as $finding) {
            $low = 0;
            $high = count($chosen);
            while ($low < $high) {
                $middle = ($low + $high) >> 1;
                if ($chosen[$middle]->start < $finding->start) {
                    $low = $middle + 1;
                } else {
                    $high = $middle;
                }
            }
            if ($low > 0 && $chosen[$low - 1]->end > $finding->start) {
                continue;
            }
            if ($low < count($chosen) && $chosen[$low]->start < $finding->end) {
                continue;
            }
            array_splice($chosen, $low, 0, [$finding]);
        }

        return array_values(array_filter(
            $chosen,
            static fn (Finding $f): bool => in_array($f->entity, $wanted, true),
        ));
    }

    /**
     * Replace every identifier.
     *
     * Styles: "label" gives [NIK]; "partial" keeps the last four characters; "hash" gives a keyed
     * HMAC-SHA256 pseudonym and needs a secret $key. Partial and hash output can still count
     * as personal data.
     *
     * @param list<string>|null $entities
     */
    public static function mask(
        #[\SensitiveParameter] string $text,
        string $style = 'label',
        #[\SensitiveParameter] ?string $key = null,
        ?array $entities = null,
        float $minScore = self::DEFAULT_MIN_SCORE,
    ): string {
        if (!in_array($style, ['label', 'partial', 'hash'], true)) {
            throw new \InvalidArgumentException('unknown style; use label, partial or hash');
        }
        // The space of possible NIKs is small enough to brute-force an unkeyed hash.
        if ($style === 'hash' && strlen($key ?? '') < self::MIN_KEY_BYTES) {
            throw new \InvalidArgumentException(
                'style "hash" needs a secret key of at least ' . self::MIN_KEY_BYTES . ' bytes',
            );
        }
        $output = '';
        $position = 0;
        foreach (self::detect($text, $entities, $minScore) as $finding) {
            $output .= substr($text, $position, $finding->start - $position);
            $output .= match ($style) {
                'label' => "[{$finding->entity}]",
                'partial' => self::partial($finding),
                'hash' => sprintf('[%s:%s]', $finding->entity, substr(
                    hash_hmac('sha256', "{$finding->entity}:{$finding->normalized()}", (string) $key),
                    0,
                    16,
                )),
            };
            $position = $finding->end;
        }

        return $output . substr($text, $position);
    }

    private static function partial(Finding $finding): string
    {
        $value = $finding->value;
        if ($finding->entity === 'EMAIL') {
            [$name, $domain] = explode('@', $value);

            return (strlen($name) > 1 ? $name[0] : '') . "***@$domain";
        }
        if ($finding->entity === 'IP') {
            return implode('.', [...array_slice(explode('.', $value), 0, 2), '*', '*']);
        }
        $hidden = (int) preg_match_all('/[0-9A-Za-z]/', $value) - 4;

        return $hidden > 0 ? (string) preg_replace('/[0-9A-Za-z]/', '*', $value, $hidden) : $value;
    }

    /** @return list<Finding> */
    private static function candidates(string $text): array
    {
        $found = [];
        $add = static function (array $results, int $start, string $value) use (&$found): void {
            foreach ($results as $result) {
                if ($result !== null) {
                    [$entity, $score, $reason] = $result;
                    $end = $start + strlen($value);
                    $found[] = new Finding($entity, $start, $end, round($score, 2), $reason, $value);
                }
            }
        };
        foreach (self::PATTERNS as $kind => $pattern) {
            foreach (self::matches($pattern, $text) as [$raw, $offset]) {
                $end = $offset + strlen($raw);
                $value = (string) preg_replace('/^' . self::SEP . '+/', '', $raw);
                $start = $end - strlen($value);
                if ($kind !== 'npwp' && self::startsWithLetter(substr($text, $end, 4))) {
                    continue; // part of a longer alphanumeric code
                }
                $context = self::context($text, $start, $end);
                if ($context === null && self::endsWithLetter(substr($text, max(0, $start - 4), min(4, $start)))) {
                    continue;
                }
                if ($kind === 'phone') {
                    $add([self::scorePhone($value, $context)], $start, $value);
                } elseif ($kind === 'bank') {
                    $before = substr($text, max(0, $start - 6), min(6, $start));
                    if ($context === 'BANK_ACCOUNT' && preg_match(self::AMOUNT, $before) !== 1) {
                        $add([['BANK_ACCOUNT', 0.8, '10-16 digits with a bank label']], $start, $value);
                    }
                } else {
                    $add(self::scoreNumber(Identifiers::digits($value), $kind === 'npwp', $context), $start, $value);
                }
            }
        }
        foreach (self::matches(self::PASSPORT, $text) as [$value, $start]) {
            if (self::context($text, $start, $start + strlen($value)) === 'PASSPORT') {
                $add([['PASSPORT', 0.9, 'passport format with a label']], $start, $value);
            }
        }
        foreach (self::matches(self::EMAIL, $text) as [$value, $start]) {
            // Skip SSH remotes (git@github.com) and image names (logo@2x.png).
            if (!str_starts_with($value, 'git@') && preg_match(self::IMAGE_NAME, $value) !== 1) {
                $add([['EMAIL', 0.95, 'email address']], $start, $value);
            }
        }
        foreach (self::matches(self::IP, $text) as [$value, $start]) {
            $add([self::scoreIp($value)], $start, $value);
        }

        return $found;
    }

    /** Return the entity of the nearest label, "negative" for a contradicting one, or null. */
    private static function context(string $text, int $start, int $end): ?string
    {
        // 48 characters are at most 192 bytes.
        $window = substr($text, max(0, $start - 4 * self::CONTEXT_CHARS), min($start, 4 * self::CONTEXT_CHARS));
        $before = self::lastCharacters($window);
        // A label belongs to the first number that follows it.
        $numbers = self::matches('/[0-9](?:[ .\-]?[0-9]){7,}/', $before);
        if ($numbers !== []) {
            [$raw, $offset] = $numbers[count($numbers) - 1];
            $before = substr($before, $offset + strlen($raw));
        }
        $bestEnd = -1;
        $best = null;
        foreach (Rules::LABELS as $name => $words) {
            foreach (self::matches(self::labelPattern($words), $before) as [$raw, $offset]) {
                if ($offset + strlen($raw) > $bestEnd) {
                    $bestEnd = $offset + strlen($raw);
                    $best = $name;
                }
            }
        }
        if ($best !== null) {
            return $best;
        }
        if (preg_match('/\G[ \t\r\n]{0,2}[(\[][ \t\r\n]?/', $text, $opening, 0, $end) === 1) {
            // Labels are ASCII and far shorter than this window.
            $after = substr($text, $end + strlen($opening[0]), self::CONTEXT_CHARS);
            foreach (Rules::LABELS as $name => $words) {
                if (preg_match(self::labelPattern($words) . 'A', $after) === 1) {
                    return $name;
                }
            }
        }

        return null;
    }

    private static function labelPattern(string $words): string
    {
        return '/(?<![A-Za-z])(?:' . $words . ')(?![A-Za-z])/i';
    }

    /** @return array{string, float, string}|null */
    private static function scoreNik(string $number, ?string $context): ?array
    {
        $nik = Identifiers::parseNik($number);
        if ($context === 'KK') {
            // Same layout as a NIK, with the registration date and without the +40 rule.
            if ($nik === null || $nik['sex'] === 'female') {
                return ['KK', 0.55, 'label KK, but the structure is unusual'];
            }
            $score = max(0.7, min(0.98, self::REGION_SCORE[$nik['regionMatch']] + 0.22));

            return ['KK', $score, "valid date, region match: {$nik['regionMatch']}" . self::LABELLED];
        }
        if ($nik === null) {
            return $context === 'NIK' ? ['NIK', 0.55, 'label NIK/KTP, but the structure is unusual'] : null;
        }
        $score = self::REGION_SCORE[$nik['regionMatch']];
        $reason = "valid birth date, region match: {$nik['regionMatch']}";

        return match (true) {
            self::isIdLabel($context) => ['NIK', max(0.7, min(0.98, $score + 0.22)), $reason . self::LABELLED],
            self::contradicts($context) => ['NIK', max(0.05, $score - 0.4), $reason . self::CONTRADICTED],
            default => ['NIK', $score, $reason],
        };
    }

    /** @return array{string, float, string}|null */
    private static function scoreNpwp(string $number, bool $formatted, ?string $context): ?array
    {
        if (strlen($number) === 16 && $number[0] !== '0') {
            return $context === 'NPWP' ? ['NPWP', 0.6, '16 digits with an NPWP label'] : null;
        }
        $checksum = Identifiers::npwpChecksumValid($number);
        $note = $checksum ? 'check digit matches' : 'check digit does not match';
        [$score, $reason] = $formatted
            ? [$checksum ? 0.85 : 0.45, "NPWP punctuation, $note"]
            : [$checksum ? 0.35 : 0.1, strlen($number) . " digits, $note"];

        return match (true) {
            self::isIdLabel($context) => ['NPWP', $checksum ? 0.95 : 0.7, $reason . self::LABELLED],
            self::contradicts($context) => ['NPWP', max(0.05, $score - 0.3), $reason . self::CONTRADICTED],
            default => ['NPWP', $score, $reason],
        };
    }

    /** @return array{string, float, string}|null */
    private static function scoreNitku(string $number, ?string $context): ?array
    {
        if ($context === 'NITKU' || $context === 'NPWP') {
            return ['NITKU', 0.95, '22 digits, label nearby'];
        }
        $base = substr($number, 0, 16);
        $region = Identifiers::parseNik($base)['regionMatch'] ?? null;
        if ($region === 'subdistrict' || $region === 'district') {
            [$score, $reason] = [0.7, '22 digits starting with a plausible NIK'];
        } elseif ($base[0] === '0' && Identifiers::npwpChecksumValid($base)) {
            [$score, $reason] = [0.55, '22 digits starting with a plausible NPWP'];
        } else {
            return null;
        }

        return self::contradicts($context)
            ? ['NITKU', $score - 0.4, $reason . self::CONTRADICTED]
            : ['NITKU', $score, $reason];
    }

    /** @return array{string, float, string}|null */
    private static function scorePhone(string $value, ?string $context): ?array
    {
        if (Identifiers::normalizeMobile($value) === null) {
            return null;
        }
        $number = Identifiers::digits($value);
        [$score, $reason] = match (true) {
            str_contains($value, '+62') => [0.9, '+62 mobile prefix'],
            str_starts_with($number, '62') => [0.65, '62 mobile prefix'],
            str_starts_with($number, '0') => [0.7, '08 mobile prefix'],
            default => [0.2, 'mobile number without prefix'],
        };

        return match (true) {
            $context === 'PHONE' => ['PHONE', max(0.65, min(0.97, $score + 0.25)), $reason . self::LABELLED],
            self::contradicts($context), self::isIdLabel($context) => ['PHONE', max(0.05, $score - 0.35), $reason . self::CONTRADICTED],
            default => ['PHONE', $score, $reason],
        };
    }

    /**
     * Score a run of digits by its length.
     *
     * @return list<array{string, float, string}|null>
     */
    private static function scoreNumber(string $number, bool $formatted, ?string $context): array
    {
        return match (true) {
            $formatted => [self::scoreNpwp($number, true, $context)],
            strlen($number) === 22 => [self::scoreNitku($number, $context)],
            strlen($number) === 18 => [self::scoreNip($number, $context)],
            strlen($number) === 16 => [
                self::scoreNik($number, $context),
                self::scoreNpwp($number, false, $context),
                self::scoreCard($number, $context),
            ],
            strlen($number) === 15 => [
                self::scoreNpwp($number, false, $context),
                self::scoreCard($number, $context),
            ],
            default => [self::scoreLabelled($number, $context)],
        };
    }

    private static function nipPlausible(string $number): bool
    {
        $birthYear = (int) substr($number, 0, 4);
        $age = (int) substr($number, 8, 4) - $birthYear;
        $month = (int) substr($number, 12, 2);

        return $birthYear >= 1930
            && checkdate((int) substr($number, 4, 2), (int) substr($number, 6, 2), $birthYear)
            && $age >= 15 && $age <= 65
            // PPPK numbers have 21, 22... in place of the month.
            && (($month >= 1 && $month <= 12) || ($month >= 21 && $month <= 29))
            && ($number[14] === '1' || $number[14] === '2')
            && !str_ends_with($number, '000');
    }

    /** @return array{string, float, string}|null */
    private static function scoreNip(string $number, ?string $context): ?array
    {
        if (!self::nipPlausible($number)) {
            return $context === 'NIP' ? ['NIP', 0.6, '18 digits with a NIP label'] : null;
        }
        $reason = 'valid birth and appointment dates';

        return match (true) {
            $context === 'NIP' => ['NIP', 0.97, $reason . self::LABELLED],
            self::contradicts($context) => ['NIP', 0.4, $reason . self::CONTRADICTED],
            default => ['NIP', 0.8, $reason],
        };
    }

    /** @return array{string, float, string}|null */
    private static function scoreCard(string $number, ?string $context): ?array
    {
        $prefix = (int) substr($number, 0, 4);
        $two = intdiv($prefix, 100);
        $network = strlen($number) === 15
            ? $two === 34 || $two === 37
            : $number[0] === '4' || ($two >= 51 && $two <= 55) || ($prefix >= 2221 && $prefix <= 2720)
                || ($prefix >= 3528 && $prefix <= 3589) || $two === 62;
        if (!Identifiers::luhnValid($number) || !($network || $context === 'CARD')) {
            return $context === 'CARD' && strlen($number) === 16
                ? ['CARD', 0.55, '16 digits with a card label']
                : null;
        }

        return match (true) {
            in_array($context, self::MONEY_LABELS, true) => ['CARD', 0.97, 'card checksum matches, label nearby'],
            $context !== null => ['CARD', 0.3, 'card checksum matches' . self::CONTRADICTED],
            default => ['CARD', 0.6, 'card network and checksum match'],
        };
    }

    /**
     * Score numbers that have no recognizable structure and so need a label.
     *
     * @return array{string, float, string}|null
     */
    private static function scoreLabelled(string $number, ?string $context): ?array
    {
        $length = strlen($number);

        return match (true) {
            $context === 'BPJS' && ($length === 11 || $length === 13)
                => ['BPJS', 0.85, "$length digits with a BPJS label"],
            $context === 'NISN' && $length === 10 => ['NISN', 0.85, '10 digits with a NISN label'],
            default => null,
        };
    }

    /** @return array{string, float, string}|null */
    private static function scoreIp(string $value): ?array
    {
        $parts = explode('.', $value);
        foreach ($parts as $part) {
            if ((int) $part > 255 || (strlen($part) > 1 && $part[0] === '0')) {
                return null;
            }
        }

        // Unspecified and loopback addresses identify nobody.
        return $parts[0] === '0' || $parts[0] === '127' ? null : ['IP', 0.8, 'IPv4 address'];
    }

    /** Whether the label says that a number is not an ID number. */
    private static function contradicts(?string $context): bool
    {
        return $context === 'negative' || in_array($context, self::MONEY_LABELS, true);
    }

    private static function isIdLabel(?string $context): bool
    {
        return in_array($context, self::ID_LABELS, true);
    }

    /** @return list<array{string, int}> */
    private static function matches(string $pattern, string $text): array
    {
        if (preg_match_all($pattern, $text, $matches, PREG_OFFSET_CAPTURE) === false) {
            // Never report "nothing found" when the scan did not finish.
            throw new \RuntimeException('nirnama could not scan the text: ' . preg_last_error_msg());
        }

        return $matches[0];
    }

    private static function lastCharacters(string $text): string
    {
        $position = strlen($text);
        for ($count = 0; $position > 0 && $count < self::CONTEXT_CHARS; $count++) {
            $position--;
            while ($position > 0 && (ord($text[$position]) & 0xC0) === 0x80) {
                $position--;
            }
        }

        return substr($text, $position);
    }

    private static function length(string $value): int
    {
        return (int) preg_match_all('/[^\x80-\xBF]/', $value);
    }

    private static function startsWithLetter(string $bytes): bool
    {
        return preg_match('/^[\x00-\x7F]|^[\xC0-\xFF][\x80-\xBF]+/', $bytes, $first) === 1
            && preg_match('/^\pL/u', $first[0]) === 1;
    }

    private static function endsWithLetter(string $bytes): bool
    {
        return preg_match('/(?:[\x00-\x7F]|[\xC0-\xFF][\x80-\xBF]+)$/D', $bytes, $last) === 1
            && preg_match('/^\pL/u', $last[0]) === 1;
    }
}
