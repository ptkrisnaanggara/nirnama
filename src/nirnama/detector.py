"""Find Indonesian personal identifiers in free text."""

from __future__ import annotations

import re
from bisect import bisect_left
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from datetime import date
from enum import Enum

from .identifiers import (
    digits,
    luhn_valid,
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
    KK = "KK"
    NPWP = "NPWP"
    NITKU = "NITKU"
    NIP = "NIP"
    NISN = "NISN"
    BPJS = "BPJS"
    PASSPORT = "PASSPORT"
    PHONE = "PHONE"
    EMAIL = "EMAIL"
    CARD = "CARD"
    BANK_ACCOUNT = "BANK_ACCOUNT"
    IP = "IP"

    def __str__(self) -> str:
        return self.value


# IP addresses fill most server logs, so they are reported only on request.
DEFAULT_ENTITIES = frozenset(Entity) - {Entity.IP}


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
        if self.entity is Entity.EMAIL:
            return self.value.lower()
        if self.entity is Entity.PASSPORT:
            return self.value.upper()
        if self.entity is Entity.IP:
            return self.value
        return digits(self.value)


_SEP = r"[ .\-\u00a0\u2010-\u2013]"
_START = r"(?<![0-9])(?<![0-9][.,])"
_END = r"(?![0-9])(?![.,][0-9])"

_PLAIN = re.compile(
    rf"{_START}(?:[0-9]{{22}}|[0-9]{{18}}|[0-9]{{15,16}}|[0-9]{{13}}|[0-9]{{10,11}}){_END}"
)
_GROUPED = re.compile(
    rf"{_START}(?:[0-9]{{4}}(?P<a>{_SEP})[0-9]{{4}}(?P=a)[0-9]{{4}}(?P=a)[0-9]{{4}}"
    rf"|[0-9]{{6}}(?P<b>{_SEP})[0-9]{{6}}(?P=b)[0-9]{{4}}"
    rf"|[0-9]{{2}}(?P<c>{_SEP})[0-9]{{2}}(?P=c)[0-9]{{2}}(?P=c)[0-9]{{6}}(?P=c)[0-9]{{4}}"
    rf"|[0-9]{{8}}(?P<d>{_SEP})[0-9]{{6}}(?P=d)[0-9](?P=d)[0-9]{{3}}){_END}"
)
_FORMATTED_NPWP = re.compile(
    rf"{_START}0?[0-9]{{2}}[. ][0-9]{{3}}[. ][0-9]{{3}}[. ][0-9]"
    rf"[\-. \u2010-\u2013][0-9]{{3}}[. ][0-9]{{3}}{_END}"
)
_PHONE = re.compile(
    rf"(?<![0-9])(?<![0-9][.,\-])(?:\(?\+?62\)?{_SEP}?(?:\(0\)|0)?|0)?{_SEP}?"
    rf"8[1-35-9](?:{_SEP}?[0-9]){{7,10}}(?![0-9])(?![.,\-][0-9])"
)

_BANK_ACCOUNT = re.compile(
    r"(?<![0-9])(?<![0-9][.,\-])[0-9](?:-?[0-9]){9,15}(?![0-9])(?![.,\-][0-9])"
)
_PASSPORT = re.compile(r"(?<![0-9A-Za-z])[A-Za-z]{1,2}[0-9]{6,7}(?![0-9A-Za-z])")
_EMAIL = re.compile(
    r"(?<![A-Za-z0-9._%+\-])[A-Za-z0-9._%+\-]{1,64}@"
    r"(?:[A-Za-z0-9\-]{1,63}\.){1,8}[A-Za-z]{2,24}(?![A-Za-z0-9])"
)
_IMAGE_NAME = re.compile(r"\.(?:png|jpe?g|gif|svg|webp)\Z", re.IGNORECASE)
_IP = re.compile(r"(?<![0-9A-Za-z.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![0-9A-Za-z])(?!\.[0-9])")
_AMOUNT = re.compile(r"(?:Rp|IDR)\.?[ \u00a0]?\Z", re.IGNORECASE | re.ASCII)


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
            rf"national{_GAP}id(?:entity)?",
            rf"id{_GAP}card",
        )
    ),
    Entity.KK: "|".join(("KK", rf"kartu{_GAP}keluarga")),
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
    Entity.NIP: "|".join(
        (
            "NIP(?:PPPK)?",
            rf"NI{_GAP}PPPK",
            rf"nomor{_GAP}induk{_GAP}(?:pegawai|PPPK)",
        )
    ),
    Entity.NISN: "|".join(("NISN", rf"nomor{_GAP}induk{_GAP}siswa{_GAP}nasional")),
    Entity.BPJS: "|".join(
        ("BPJS(?:TK)?", "JKN", "KIS", "KPJ", "jamsostek", "BPJamsostek", "ketenagakerjaan")
    ),
    Entity.PASSPORT: "|".join(("paspor", "passport")),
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
    Entity.CARD: "|".join((rf"kartu{_GAP}(?:kredit|debit|ATM)", rf"(?:credit|debit){_GAP}card")),
    Entity.BANK_ACCOUNT: "|".join(
        (
            "rek(?:ening)?",
            "norek",
            rf"bank{_GAP}account",
            "BCA",
            "BRI",
            "BNI",
            "BSI",
            "BTN",
            # "mandiri" alone is an everyday word (independent).
            rf"(?:bank|transfer|tf|ke){_GAP}mandiri",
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
        "VA",
        rf"virtual{_GAP}account",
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
_MONEY_LABELS = (Entity.CARD, Entity.BANK_ACCOUNT)
_Score = tuple[Entity, float, str]


def _contradicts(context: _Context) -> bool:
    """Whether the label says that a number is not an ID number."""
    return context.negative or context.label in _MONEY_LABELS


_REGION_SCORE = {"subdistrict": 0.75, "district": 0.65, "province": 0.4, "unknown": 0.1}


def _score_nik(number: str, context: _Context) -> _Score | None:
    nik = parse_nik(number)
    labelled = context.label in _ID_LABELS
    if context.label is Entity.KK:
        # Same layout as a NIK, with the registration date and without the +40 rule.
        if nik is None or nik.sex == "female":
            return Entity.KK, 0.55, "label KK, but the structure is unusual"
        score = max(0.7, min(0.98, _REGION_SCORE[nik.region_match] + 0.22))
        return Entity.KK, score, f"valid date, region match: {nik.region_match}, label nearby"
    if nik is None:
        if context.label is Entity.NIK:
            return Entity.NIK, 0.55, "label NIK/KTP, but the structure is unusual"
        return None
    score = _REGION_SCORE[nik.region_match]
    reason = f"valid birth date, region match: {nik.region_match}"
    if labelled:
        return Entity.NIK, max(0.7, min(0.98, score + 0.22)), reason + ", label nearby"
    if _contradicts(context):
        return Entity.NIK, max(0.05, score - 0.4), reason + ", label suggests another number"
    return Entity.NIK, score, reason


def _score_npwp(number: str, formatted: bool, context: _Context) -> _Score | None:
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
    if _contradicts(context):
        return Entity.NPWP, max(0.05, score - 0.3), reason + ", label suggests another number"
    return Entity.NPWP, score, reason


def _score_nitku(number: str, context: _Context) -> _Score | None:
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
    if _contradicts(context):
        return Entity.NITKU, score - 0.4, reason + ", label suggests another number"
    return Entity.NITKU, score, reason


def _score_phone(value: str, context: _Context) -> _Score | None:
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
    if _contradicts(context) or context.label in _ID_LABELS:
        return Entity.PHONE, max(0.05, score - 0.35), reason + ", label suggests another number"
    return Entity.PHONE, score, reason


def _nip_plausible(number: str) -> bool:
    """Check YYYYMMDD birth, YYYYMM appointment (PPPK: YYYY21...), sex and serial."""
    birth_year, start_year, month = int(number[:4]), int(number[8:12]), int(number[12:14])
    try:
        date(birth_year, int(number[4:6]), int(number[6:8]))
    except ValueError:
        return False
    return (
        birth_year >= 1930
        and 15 <= start_year - birth_year <= 65
        and (1 <= month <= 12 or 21 <= month <= 29)
        and number[14] in "12"
        and number[15:] != "000"
    )


def _score_nip(number: str, context: _Context) -> _Score | None:
    if not _nip_plausible(number):
        if context.label is Entity.NIP:
            return Entity.NIP, 0.6, "18 digits with a NIP label"
        return None
    reason = "valid birth and appointment dates"
    if context.label is Entity.NIP:
        return Entity.NIP, 0.97, reason + ", label nearby"
    if _contradicts(context):
        return Entity.NIP, 0.4, reason + ", label suggests another number"
    return Entity.NIP, 0.8, reason


def _score_card(number: str, context: _Context) -> _Score | None:
    prefix = int(number[:4])
    network = (
        prefix // 100 in (34, 37)
        if len(number) == 15
        else prefix // 1000 == 4
        or 51 <= prefix // 100 <= 55
        or 2221 <= prefix <= 2720
        or 3528 <= prefix <= 3589
        or prefix // 100 == 62
    )
    if not luhn_valid(number) or not (network or context.label is Entity.CARD):
        if context.label is Entity.CARD and len(number) == 16:
            return Entity.CARD, 0.55, "16 digits with a card label"
        return None
    if context.label in _MONEY_LABELS:
        return Entity.CARD, 0.97, "card checksum matches, label nearby"
    if context.negative or context.label is not None:
        return Entity.CARD, 0.3, "card checksum matches, label suggests another number"
    return Entity.CARD, 0.6, "card network and checksum match"


def _score_labelled(number: str, context: _Context) -> _Score | None:
    """Score numbers that have no recognizable structure and so need a label."""
    if context.label is Entity.BPJS and len(number) in (11, 13):
        return Entity.BPJS, 0.85, f"{len(number)} digits with a BPJS label"
    if context.label is Entity.NISN and len(number) == 10:
        return Entity.NISN, 0.85, "10 digits with a NISN label"
    return None


def _score_ip(value: str) -> _Score | None:
    parts = value.split(".")
    if any(int(part) > 255 or (len(part) > 1 and part[0] == "0") for part in parts):
        return None
    if parts[0] in ("0", "127"):
        return None  # unspecified and loopback addresses identify nobody
    return Entity.IP, 0.8, "IPv4 address"


def _score_number(number: str, formatted: bool, context: _Context) -> list[_Score | None]:
    """Score a run of digits by its length."""
    if formatted:
        return [_score_npwp(number, True, context)]
    if len(number) == 22:
        return [_score_nitku(number, context)]
    if len(number) == 18:
        return [_score_nip(number, context)]
    if len(number) == 16:
        return [
            _score_nik(number, context),
            _score_npwp(number, False, context),
            _score_card(number, context),
        ]
    if len(number) == 15:
        return [_score_npwp(number, False, context), _score_card(number, context)]
    return [_score_labelled(number, context)]


def _candidates(text: str) -> Iterator[Finding]:
    for pattern in (_PLAIN, _GROUPED, _FORMATTED_NPWP, _PHONE, _BANK_ACCOUNT):
        for match in pattern.finditer(text):
            start, end = match.span()
            while text[start] in " .-\u00a0\u2010\u2011\u2012\u2013":
                start += 1
            formatted = pattern is _FORMATTED_NPWP
            if end < len(text) and text[end].isalpha() and not formatted:
                continue  # part of a longer alphanumeric code
            context = _context(text, start, end)
            if start and text[start - 1].isalpha() and context == _Context():
                continue
            value = text[start:end]
            results: list[_Score | None]
            if pattern is _PHONE:
                results = [_score_phone(value, context)]
            elif pattern is _BANK_ACCOUNT:
                if context.label is not Entity.BANK_ACCOUNT or _AMOUNT.search(
                    text[max(0, start - 5) : start]
                ):
                    continue
                results = [(Entity.BANK_ACCOUNT, 0.8, "10-16 digits with a bank label")]
            else:
                results = _score_number(digits(value), formatted, context)
            yield from _findings(results, start, end, value)

    for match in _PASSPORT.finditer(text):
        if _context(text, *match.span()).label is Entity.PASSPORT:
            score = (Entity.PASSPORT, 0.9, "passport format with a label")
            yield from _findings([score], *match.span(), match.group())
    for match in _EMAIL.finditer(text):
        # Skip SSH remotes (git@github.com) and image names (logo@2x.png).
        if not match.group().startswith("git@") and not _IMAGE_NAME.search(match.group()):
            score = (Entity.EMAIL, 0.95, "email address")
            yield from _findings([score], *match.span(), match.group())
    for match in _IP.finditer(text):
        yield from _findings([_score_ip(match.group())], *match.span(), match.group())


def _findings(results: list[_Score | None], start: int, end: int, value: str) -> Iterator[Finding]:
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

    ``entities`` selects the kinds that are returned. The default is all of them
    except ``IP``. ``min_score`` drops weaker
    findings; lower it to about 0.3 when a miss costs more than a false alarm.
    """
    if not 0 <= min_score <= 1:
        raise ValueError("min_score must be between 0 and 1")
    wanted = DEFAULT_ENTITIES if entities is None else {Entity(item) for item in entities}

    chosen: list[Finding] = []  # kept sorted by start, so only neighbours can overlap
    ranked = sorted(_candidates(text), key=lambda f: (-f.score, f.start - f.end, f.start))
    for finding in ranked:
        if finding.score < min_score:
            break
        if finding.entity is Entity.IP and Entity.IP not in wanted:
            continue
        index = bisect_left(chosen, finding.start, key=lambda f: f.start)
        if index and chosen[index - 1].end > finding.start:
            continue
        if index < len(chosen) and chosen[index].start < finding.end:
            continue
        chosen.insert(index, finding)
    return [finding for finding in chosen if finding.entity in wanted]
