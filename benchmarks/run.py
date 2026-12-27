"""Compare nirnama with a plain-regex baseline on synthetic text.

Usage: python benchmarks/run.py [--seed 7] [--size 4000]

All identifiers are random. The templates were written by the same people as the
detector, so the figures show regressions and trade-offs, not real-world accuracy.
"""

import argparse
import random
import re
from collections import Counter
from collections.abc import Callable
from datetime import date, timedelta

from nirnama import detect
from nirnama._regions import SUBDISTRICTS
from nirnama.identifiers import luhn_valid

Span = tuple[str, int, int]
REGIONS = sorted(SUBDISTRICTS)

POSITIVE = {
    "NIK": [
        "NIK: {}",
        '{{"nik": "{}", "status": "aktif"}}',
        "Pelanggan atas nama Sari ({}) sudah hadir",
        "Sari,{},Bandung",
        "tolong cek data saya {} terima kasih",
        "INFO user_ktp={} login ok",
    ],
    "NPWP": [
        "NPWP {}",
        '"npwp":"{}"',
        "PT Maju Jaya, {}, Jakarta",
        "lawan transaksi {} kurang bayar",
    ],
    "PHONE": [
        "HP {}",
        "hubungi {} untuk info",
        "Sari,{},Bandung",
        "to={} status=sent",
        "bisa ke {} ya kak",
    ],
}
NEGATIVE = [
    "No resi {d16}",
    "order_id={d16}",
    "ID transaksi {d16}",
    "kode {d16} berhasil",
    "ref {d15}",
    "IMEI {d15}",
    "trace {d22}",
    "ts={epoch}",
    "kartu kredit {card}",
    "VA 8810{phone}",
    "faktur pajak 010.{d3}-26.{d8}",
    "total Rp {d3}.{d3}.{d3}",
    "resi JP{d10}",
    "span {d16} selesai",
    "order {phone}",
    "{d3}.{d3}.{d3}.{d3}:8080",
]


def number(rng: random.Random, length: int) -> str:
    return "".join(rng.choice("0123456789") for _ in range(length))


def nik(rng: random.Random) -> str:
    born = date(1950, 1, 1) + timedelta(days=rng.randrange(27_000))
    day = born.day + rng.choice([0, 40])
    value = f"{rng.choice(REGIONS)}{day:02}{born:%m%y}{rng.randint(1, 60):04}"
    if rng.random() < 0.15:
        return " ".join(value[i : i + 4] for i in range(0, 16, 4))
    return value


def npwp(rng: random.Random) -> str:
    body = f"{rng.choice([1, 2, 3, 4, 7, 8, 9]):02}{number(rng, 6)}"
    body += next(c for c in "0123456789" if luhn_valid(body + c))
    value = f"{body}{rng.randint(1, 999):03}000"
    if rng.random() < 0.3:
        return rng.choice(["0", ""]) + value
    v = value
    return f"{v[:2]}.{v[2:5]}.{v[5:8]}.{v[8]}-{v[9:12]}.{v[12:]}"


def phone(rng: random.Random) -> str:
    national = f"8{rng.choice('1235789')}{number(rng, rng.choice([8, 9, 9, 10]))}"
    prefix = rng.choice(["0", "0", "+62", "62", "+62 "])
    if rng.random() < 0.3:
        national = f"{national[:3]}-{national[3:7]}-{national[7:]}"
    return prefix + national


def dataset(rng: random.Random, size: int) -> list[tuple[str, list[Span]]]:
    makers = {"NIK": nik, "NPWP": npwp, "PHONE": phone}
    rows: list[tuple[str, list[Span]]] = []
    for index in range(size):
        if index % 2:
            entity = rng.choice(list(makers))
            value = makers[entity](rng)
            template = rng.choice(POSITIVE[entity])
            text = template.format(value)
            start = text.index(value)
            rows.append((text, [(entity, start, start + len(value))]))
        else:
            fills = {f"d{n}": number(rng, n) for n in (3, 8, 10, 15, 16, 22)}
            fills["epoch"] = str(rng.randint(1_600_000_000_000, 1_800_000_000_000))
            fills["card"] = rng.choice(["4", "51", "35"]) + number(rng, 14)
            fills["phone"] = f"08{rng.choice('1235789')}{number(rng, 9)}"
            rows.append((rng.choice(NEGATIVE).format(**fills), []))
    return rows


BASELINE = {
    "NIK": re.compile(r"\b\d{16}\b"),
    "NPWP": re.compile(r"\b\d{2}\.?\d{3}\.?\d{3}\.?\d-?\d{3}\.?\d{3}\b"),
    "PHONE": re.compile(r"(?:\+62|62|0)8\d{8,11}\b"),
}


def baseline(text: str) -> list[Span]:
    return [(e, *m.span()) for e, p in BASELINE.items() for m in p.finditer(text)]


def nirnama(text: str) -> list[Span]:
    return [(str(f.entity), f.start, f.end) for f in detect(text)]


def evaluate(tool: Callable[[str], list[Span]], rows: list[tuple[str, list[Span]]]) -> Counter[str]:
    counts: Counter[str] = Counter()
    for text, expected in rows:
        actual = set(tool(text))
        for span in actual | set(expected):
            kind = "tp" if span in actual and span in expected else "fp" if span in actual else "fn"
            counts[f"{span[0]}:{kind}"] += 1
    return counts


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=int, default=7)
    parser.add_argument("--size", type=int, default=4000)
    args = parser.parse_args()
    rows = dataset(random.Random(args.seed), args.size)
    print("| Tool | Entity | Precision | Recall |\n|---|---|---:|---:|")
    for name, tool in (("nirnama", nirnama), ("plain regex", baseline)):
        counts = evaluate(tool, rows)
        for entity in BASELINE:
            tp, fp, fn = (counts[f"{entity}:{k}"] for k in ("tp", "fp", "fn"))
            print(
                f"| {name} | {entity} | {tp / max(1, tp + fp):.1%} | {tp / max(1, tp + fn):.1%} |"
            )


if __name__ == "__main__":
    main()
