<?php

declare(strict_types=1);

// A dependency-free test runner: php php/tests/run.php

use Nirnama\Identifiers;
use Nirnama\Nirnama;

spl_autoload_register(static function (string $class): void {
    require __DIR__ . '/../src/' . substr($class, strlen('Nirnama\\')) . '.php';
});

$checks = 0;
$same = static function (mixed $expected, mixed $actual, string $about) use (&$checks): void {
    $checks++;
    if ($expected !== $actual) {
        fwrite(STDERR, "FAILED: $about\nexpected " . var_export($expected, true)
            . "\nactual " . var_export($actual, true) . "\n");
        exit(1);
    }
};
$throws = static function (callable $call, string $about) use ($same): void {
    try {
        $call();
        $same('exception', 'none', $about);
    } catch (InvalidArgumentException) {
        $same(true, true, $about);
    }
};

$json = (string) file_get_contents(__DIR__ . '/../../spec/cases.json');
$spec = json_decode($json, true, flags: JSON_THROW_ON_ERROR);
foreach ($spec['cases'] as $case) {
    ['text' => $text, 'min_score' => $min, 'entities' => $only] = $case;
    $min = (float) $min;
    $actual = [];
    foreach (Nirnama::detect($text, $only, $min) as $f) {
        $same($f->value, substr($text, $f->start, $f->end - $f->start), "offsets in $text");
        $actual[] = [
            'entity' => $f->entity, 'value' => $f->value, 'normalized' => $f->normalized(),
            'score' => $f->score, 'reason' => $f->reason,
        ];
    }
    $same($case['findings'], $actual, "findings in $text");
    $same($case['label'], Nirnama::mask($text, entities: $only, minScore: $min), "label in $text");
    $same($case['partial'], Nirnama::mask($text, 'partial', entities: $only, minScore: $min), "partial in $text");
    $same($case['hash'], Nirnama::mask($text, 'hash', $spec['hash_key'], entities: $only, minScore: $min), "hash in $text");
}
foreach ($spec['niks'] as ['value' => $value, 'parsed' => $parsed]) {
    $nik = Identifiers::parseNik($value, new DateTimeImmutable($spec['today']));
    $same($parsed === null ? null : array_values($parsed), $nik === null ? null : array_values($nik), $value);
}
foreach ($spec['numbers'] as ['value' => $value, 'mobile' => $mobile, 'npwp' => $npwp, 'npwp_checksum' => $checksum]) {
    $same($mobile, Identifiers::normalizeMobile($value), "mobile form of $value");
    $same($npwp, Identifiers::normalizeNpwp($value), "NPWP form of $value");
    $same($checksum, Identifiers::npwpChecksumValid($value), "NPWP check digit of $value");
}

$text = 'NIK 3171011708450001 dari 203.0.113.7';
$same('NIK [NIK] dari 203.0.113.7', Nirnama::mask($text), 'IP is off by default');
$same('NIK 3171011708450001 dari [IP]', Nirnama::mask($text, entities: ['IP']), 'IP on request');
$same($text, Nirnama::mask($text, entities: []), 'no entities');
$hash = static fn (string $text, string $key): string => Nirnama::mask($text, 'hash', $key);
$key = $spec['hash_key'];
$same($hash('HP 0812-3456-7890', $key), $hash('HP +6281234567890', $key), 'hash ignores notation');
$same(false, $hash('HP 081234567890', $key) === $hash('HP 081234567890', $key . '2'), 'hash depends on the key');

[$finding] = Nirnama::detect('NIK 3171011708450001');
$same(false, str_contains(print_r($finding, true) . json_encode($finding), '3171'), 'dumps hide the value');
$same("\xFF NIK [NIK] \xC3", Nirnama::mask("\xFF NIK 3171011708450001 \xC3"), 'invalid UTF-8 is still scanned');
$same([], Nirnama::detect('NIK 3171011708450001', ['PHONE']), 'entity filter');
$throws(static fn () => Nirnama::detect('x', minScore: 2.0), 'bad score');
$throws(static fn () => Nirnama::detect('x', minScore: NAN), 'NaN score');
$throws(static fn () => Nirnama::mask('x', 'hash'), 'missing key');
$throws(static fn () => Nirnama::detect('x', ['KTP']), 'bad entity');
$throws(static fn () => Nirnama::mask('x', 'rot13'), 'bad style');
$throws(static fn () => Nirnama::mask('x', 'hash', 'pendek'), 'weak key');
foreach (['8 1', '0812 ', '3171 ', '1', '+62', '01.312.', 'NIK ', 'a.', 'a@', 'a@b.', '1-'] as $unit) {
    $started = microtime(true);
    Nirnama::detect(str_repeat($unit, intdiv(60_000, strlen($unit))));
    $same(true, microtime(true) - $started < 5, "speed on $unit");
}

echo "$checks checks passed on PHP " . PHP_VERSION . "\n";
