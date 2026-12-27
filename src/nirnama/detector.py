"""Find Indonesian personal identifiers in free text."""

from __future__ import annotations

import re
from bisect import bisect_left
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from enum import Enum

from .identifiers import (
    digits,
    normalize_mobile,
    normalize_npwp,
    npwp_checksum_valid,
    parse_nik,
)

DEFAULT_MIN_SCORE = 0.5
CONTEXT_CHARS = 48


class Entity(str, Enum):
    """Kinds of identifier that nirnama detects."""

    NIK = "NIK"
    NPWP = "NPWP"
    NITKU = "NITKU"
    PHONE = "PHONE"

    def __str__(self) -> str:
        return self.value


@dataclass(frozen=True)
class Finding:
    """One detected identifier. ``value`` is hidden from ``repr`` to keep logs clean."""

    entity: Entity
    start: int
    end: int
    score: float
    """Heuristic confidence from 0 to 1. It is not a calibrated probability."""
    reason: str
    value: str = field(repr=False)

    @property
    def normalized(self) -> str:
        """Canonical form, equal for the same identifier in different notations."""
        if self.entity is Entity.PHONE:
            return normalize_mobile(self.value) or digits(self.value)
        if self.entity is Entity.NPWP:
            return normalize_npwp(self.value) or digits(self.value)
        return digits(self.value)


_SEP = r"[ .\-\u00a0\u2010-\u2013]"
_START = r"(?<![0-9])(?<![0-9][.,])"
_END = r"(?![0-9])(?![.,][0-9])"

_PLAIN = re.compile(rf"{_START}(?:[0-9]{{22}}|[0-9]{{16}}|[0-9]{{15}}){_END}")
_GROUPED_16 = re.compile(
    rf"{_START}(?:[0-9]{{4}}(?P<a>{_SEP})[0-9]{{4}}(?P=a)[0-9]{{4}}(?P=a)[0-9]{{4}}"
    rf"|[0-9]{{6}}(?P<b>{_SEP})[0-9]{{6}}(?P=b)[0-9]{{4}}"
    rf"|[0-9]{{2}}(?P<c>{_SEP})[0-9]{{2}}(?P=c)[0-9]{{2}}(?P=c)[0-9]{{6}}(?P=c)[0-9]{{4}}){_END}"
)
_FORMATTED_NPWP = re.compile(
    rf"{_START}0?[0-9]{{2}}[. ][0-9]{{3}}[. ][0-9]{{3}}[. ][0-9]"
    rf"[\-. \u2010-\u2013][0-9]{{3}}[. ][0-9]{{3}}{_END}"
)
_PHONE = re.compile(
    rf"(?<![0-9])(?<![0-9][.,\-])(?:\(?\+?62\)?{_SEP}?(?:\(0\)|0)?|0)?{_SEP}?"
    rf"8[1-35-9](?:{_SEP}?[0-9]){{7,10}}(?![0-9])(?![.,\-][0-9])"
)


def _labels(words: str) -> re.Pattern[str]:
    # Letters only as boundaries, so that "no_ktp", "nik=" and "NIK3171..." all match.
    return re.compile(rf"(?<![A-Za-z])(?:{words})(?![A-Za-z])", re.IGNORECASE | re.ASCII)


# Shared with the other languages by scripts/sync_ports.py, so use only syntax that
# RE2, PCRE and JavaScript also accept: no lookaround and no backreferences.
_GAP = r"[ _.\-]*"
_POSITIVE_WORDS = {
    Entity.NIK: "|".join(
        (
            "e?NIK",
            rf"(?:no(?:mor)?{_GAP})?(?:e{_GAP})?KTP",
            "KTP(?:el)?",
            "KITAS",
            "KITAP",
            rf"nomor{_GAP}induk{_GAP}kependudukan",
            rf"kartu{_GAP}keluarga",
            rf"national{_GAP}id(?:entity)?",
            rf"id{_GAP}card",
        )
    ),
    Entity.NPWP: "|".join(
        (
            "NPWP(?:P?D)?",
            rf"nomor{_GAP}pokok{_GAP}wajib{_GAP}pajak",
            "TIN",
            rf"tax{_GAP}id",
        )
    ),
    Entity.NITKU: "|".join(
        (
            "NITKU",
            rf"nomor{_GAP}identitas{_GAP}tempat{_GAP}kegiatan{_GAP}usaha",
            rf"id{_GAP}TKU",
        )
    ),
    Entity.PHONE: "|".join(
        (
            "HP",
            "WA",
            "whats?app",
            "handphone",
            "ponsel",
            "seluler",
            "telp?",
            "tlp",
            "telepon",
            "telephone",
            "phone",
            "mobile",
            "msisdn",
            "gsm",
            rf"no{_GAP}(?:HP|WA|telp?)",
            r"(?:hubungi|kontak|contact|call|sms)",
        )
    ),
}
_NEGATIVE_WORDS = "|".join(
    (
        "resi",
        "awb",
        "tracking",
        "order",
        "pesanan",
        "invoice",
        "inv",
        "transaksi",
        "trx",
        "transaction",
        "ref(?:erensi|erence)?",
        "sku",
        "imei",
        "isbn",
        "barcode",
        "voucher",
        "token",
        rf"(?:nomor{_GAP}|no{_GAP})?seri",
        rf"kartu{_GAP}(?:kredit|debit)",
        rf"(?:credit|debit){_GAP}card",
        "VA",
        rf"virtual{_GAP}account",
        "rek(?:ening)?",
        "norek",
        rf"faktur{_GAP}pajak",
        "NSFP",
    )
)
_POSITIVE = {entity: _labels(words) for entity, words in _POSITIVE_WORDS.items()}
_NEGATIVE = _labels(_NEGATIVE_WORDS)
_LONG_NUMBER = re.compile(r"[0-9](?:[ .\-]?[0-9]){7,}")
_TRAILING_LABEL = re.compile(r"[ \t\r\n]{0,2}[(\[][ \t\r\n]?")


@dataclass(frozen=True)
class _Context:
    label: Entity | None = None
    negative: bool = False


def _context(text: str, start: int, end: int) -> _Context:
    """Find the label nearest to a candidate, looking just before and right after it."""
    before = text[max(0, start - CONTEXT_CHARS) : start]
    # A label belongs to the first number that follows it.
    for number in _LONG_NUMBER.finditer(text[max(0, start - CONTEXT_CHARS) : start]):
        before = text[max(0, start - CONTEXT_CHARS) + number.end() : start]

    best_end, best = -1, _Context()
    for entity, pattern in _POSITIVE.items():
        for match in pattern.finditer(before):
            if match.end() > best_end:
                best_end, best = match.end(), _Context(label=entity)
    for match in _NEGATIVE.finditer(before):
        if match.end() > best_end:
            best_end, best = match.end(), _Context(negative=True)
    if best_end >= 0:
        return best

    opening = _TRAILING_LABEL.match(text, end)
    if opening:
        after = text[opening.end() : opening.end() + CONTEXT_CHARS]
        for entity, pattern in _POSITIVE.items():
            if pattern.match(after):
                return _Context(label=entity)
        if _NEGATIVE.match(after):
            return _Context(negative=True)
    return best


_ID_LABELS = (Entity.NIK, Entity.NPWP, Entity.NITKU)
_REGION_SCORE = {"subdistrict": 0.75, "district": 0.65, "province": 0.4, "unknown": 0.1}


def _score_nik(number: str, context: _Context) -> tuple[Entity, float, str] | None:
    nik = parse_nik(number)
    labelled = context.label in _ID_LABELS
    if nik is None:
        if context.label is Entity.NIK:
            return Entity.NIK, 0.55, "label NIK/KTP, but the structure is unusual"
        return None
    score = _REGION_SCORE[nik.region_match]
    reason = f"valid birth date, region match: {nik.region_match}"
    if labelled:
        return Entity.NIK, max(0.7, min(0.98, score + 0.22)), reason + ", label nearby"
    if context.negative:
        return Entity.NIK, max(0.05, score - 0.4), reason + ", label suggests another number"
    return Entity.NIK, score, reason


def _score_npwp(
    number: str, formatted: bool, context: _Context
) -> tuple[Entity, float, str] | None:
    checksum = npwp_checksum_valid(number)
    labelled = context.label in _ID_LABELS
    if len(number) == 16 and number[0] != "0":
        # Issued since PMK 112/2022 without a documented internal structure.
        if context.label is Entity.NPWP:
            return Entity.NPWP, 0.6, "16 digits with an NPWP label"
        return None
    note = "check digit matches" if checksum else "check digit does not match"
    if formatted:
        score = 0.85 if checksum else 0.45
        reason = f"NPWP punctuation, {note}"
    else:
        score = 0.35 if checksum else 0.1
        reason = f"{len(number)} digits, {note}"
    if labelled:
        return Entity.NPWP, 0.95 if checksum else 0.7, reason + ", label nearby"
    if context.negative:
        return Entity.NPWP, max(0.05, score - 0.3), reason + ", label suggests another number"
    return Entity.NPWP, score, reason


def _score_nitku(number: str, context: _Context) -> tuple[Entity, float, str] | None:
    nik = parse_nik(number[:16])
    base = number[:16]
    if context.label in (Entity.NITKU, Entity.NPWP):
        return Entity.NITKU, 0.95, "22 digits, label nearby"
    if nik is not None and nik.region_match in ("subdistrict", "district"):
        score, reason = 0.7, "22 digits starting with a plausible NIK"
    elif base[0] == "0" and npwp_checksum_valid(base):
        score, reason = 0.55, "22 digits starting with a plausible NPWP"
    else:
        return None
    if context.negative:
        return Entity.NITKU, score - 0.4, reason + ", label suggests another number"
    return Entity.NITKU, score, reason


def _score_phone(value: str, context: _Context) -> tuple[Entity, float, str] | None:
    if normalize_mobile(value) is None:
        return None
    number = digits(value)
    if "+62" in value:
        score, reason = 0.9, "+62 mobile prefix"
    elif number.startswith("62"):
        score, reason = 0.65, "62 mobile prefix"
    elif number.startswith("0"):
        score, reason = 0.7, "08 mobile prefix"
    else:
        score, reason = 0.2, "mobile number without prefix"
    if context.label is Entity.PHONE:
        return Entity.PHONE, max(0.65, min(0.97, score + 0.25)), reason + ", label nearby"
    if context.negative or context.label in _ID_LABELS:
        return Entity.PHONE, max(0.05, score - 0.35), reason + ", label suggests another number"
    return Entity.PHONE, score, reason


def _candidates(text: str) -> Iterator[Finding]:
    for pattern in (_PLAIN, _GROUPED_16, _FORMATTED_NPWP, _PHONE):
        for match in pattern.finditer(text):
            start, end = match.span()
            while text[start] in " .-\u00a0\u2010\u2011\u2012\u2013":
                start += 1
            if end < len(text) and text[end].isalpha() and pattern is not _FORMATTED_NPWP:
                continue  # part of a longer alphanumeric code
            context = _context(text, start, end)
            if start and text[start - 1].isalpha() and context == _Context():
                continue
            value = text[start:end]
            number = digits(value)
            results: list[tuple[Entity, float, str] | None]
            if pattern is _PHONE:
                results = [_score_phone(value, context)]
            elif len(number) == 22:
                results = [_score_nitku(number, context)]
            elif len(number) == 16 and pattern is not _FORMATTED_NPWP:
                results = [_score_nik(number, context), _score_npwp(number, False, context)]
            else:
                results = [_score_npwp(number, pattern is _FORMATTED_NPWP, context)]
            for result in results:
                if result:
                    entity, score, reason = result
                    yield Finding(entity, start, end, round(score, 2), reason, value)


def detect(
    text: str,
    *,
    entities: Iterable[Entity | str] | None = None,
    min_score: float = DEFAULT_MIN_SCORE,
) -> list[Finding]:
    """Return non-overlapping findings in ``text``, ordered by position.

    ``entities`` limits the kinds that are returned. ``min_score`` drops weaker
    findings; lower it to about 0.3 when a miss costs more than a false alarm.
    """
    if not 0 <= min_score <= 1:
        raise ValueError("min_score must be between 0 and 1")
    wanted = set(Entity) if entities is None else {Entity(item) for item in entities}

    chosen: list[Finding] = []  # kept sorted by start, so only neighbours can overlap
    ranked = sorted(_candidates(text), key=lambda f: (-f.score, f.start - f.end, f.start))
    for finding in ranked:
        if finding.score < min_score:
            break
        index = bisect_left(chosen, finding.start, key=lambda f: f.start)
        if index and chosen[index - 1].end > finding.start:
            continue
        if index < len(chosen) and chosen[index].start < finding.end:
            continue
        chosen.insert(index, finding)
    return [finding for finding in chosen if finding.entity in wanted]
