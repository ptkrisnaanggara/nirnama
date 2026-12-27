<?php

declare(strict_types=1);

namespace Nirnama;

/** Structural checks. None of them can tell whether a number was really issued. */
final class Identifiers
{
    /** @var array<string, true>|null */
    private static ?array $regions = null;

    public static function digits(string $value): string
    {
        return (string) preg_replace('/[^0-9]/', '', $value);
    }

    /**
     * Parse a NIK, or return null if its structure is impossible.
     *
     * The century of birthDate is a guess: a NIK stores only two year digits.
     *
     * @return array{regionCode: string, regionMatch: string, birthDate: string, sex: string, serial: string}|null
     */
    public static function parseNik(string $value, ?\DateTimeInterface $today = null): ?array
    {
        $number = self::digits($value);
        if (strlen($number) !== 16 || str_ends_with($number, '0000')) {
            return null;
        }
        $day = (int) substr($number, 6, 2);
        $sex = $day > 40 ? 'female' : 'male';
        $day = $day > 40 ? $day - 40 : $day;
        $month = (int) substr($number, 8, 2);
        $limit = ($today ?? new \DateTimeImmutable())->format('Y-m-d');
        $birthDate = null;
        foreach ([2000, 1900] as $century) {
            $year = $century + (int) substr($number, 10, 2);
            $iso = sprintf('%04d-%02d-%02d', $year, $month, $day);
            if (checkdate($month, $day, $year) && $iso <= $limit) {
                $birthDate = $iso;
                break;
            }
        }
        if ($birthDate === null) {
            return null;
        }

        $region = substr($number, 0, 6);
        $regions = self::regions();

        return [
            'regionCode' => $region,
            'regionMatch' => match (true) {
                isset($regions['r' . $region]) => 'subdistrict',
                isset($regions['r' . substr($region, 0, 4)]) => 'district',
                isset($regions['r' . substr($region, 0, 2)]) => 'province',
                default => 'unknown',
            },
            'birthDate' => $birthDate,
            'sex' => $sex,
            'serial' => substr($number, 12),
        ];
    }

    /** Check digit 9 of a 15-digit NPWP. A community rule, so a failure is weak evidence. */
    public static function npwpChecksumValid(string $value): bool
    {
        $number = self::digits($value);
        if (strlen($number) === 16 && $number[0] === '0') {
            $number = substr($number, 1);
        }
        $body = substr($number, 0, 9);

        return strlen($number) === 15 && $body !== '000000000' && self::luhnValid($body);
    }

    /** Return the 16-digit form of an NPWP (PMK 112/2022), or null. */
    public static function normalizeNpwp(string $value): ?string
    {
        $number = self::digits($value);

        return match (strlen($number)) {
            15 => '0' . $number,
            16 => $number,
            default => null,
        };
    }

    /** Return an Indonesian mobile number in E.164 form, or null. */
    public static function normalizeMobile(string $value): ?string
    {
        $number = preg_replace(['/^62/', '/^0/'], '', self::digits($value));

        return preg_match('/^8[1-35-9][0-9]{7,10}$/D', (string) $number) === 1 ? '+62' . $number : null;
    }

    /** Check a digit string with the Luhn (mod 10) algorithm. */
    public static function luhnValid(string $number): bool
    {
        $total = 0;
        foreach (str_split(strrev($number)) as $index => $char) {
            $digit = (int) $char;
            if ($index % 2 === 1) {
                $digit = $digit > 4 ? $digit * 2 - 9 : $digit * 2;
            }
            $total += $digit;
        }

        return $total % 10 === 0;
    }

    /** @return array<string, true> */
    private static function regions(): array
    {
        if (self::$regions === null) {
            self::$regions = [];
            foreach (explode(' ', Rules::REGIONS) as $packed) {
                $district = substr($packed, 0, 4);
                self::$regions['r' . $district] = true;
                self::$regions['r' . substr($district, 0, 2)] = true;
                foreach (str_split(substr($packed, 4), 2) as $tail) {
                    self::$regions['r' . $district . $tail] = true;
                }
            }
        }

        return self::$regions;
    }
}
