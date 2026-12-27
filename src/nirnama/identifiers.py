"""Parsing rules for single Indonesian identifiers.

None of these functions can tell whether a number was really issued. They only
check structure. The rules and their sources are listed in docs/aturan.md.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import date
from typing import Literal

from ._regions import DISTRICTS, PROVINCES, SUBDISTRICTS

RegionMatch = Literal["subdistrict", "district", "province", "unknown"]

_NOT_DIGIT = re.compile(r"[^0-9]")
_MOBILE = re.compile(r"8[1-35-9][0-9]{7,10}")


def digits(value: str) -> str:
    """Return only the ASCII digits of ``value``."""
    return _NOT_DIGIT.sub("", value)


@dataclass(frozen=True)
class Nik:
    """The parts encoded in a NIK. The value itself is hidden from ``repr``."""

    value: str = field(repr=False)
    region_code: str = field(repr=False)
    region_match: RegionMatch
    birth_date: date = field(repr=False)
    """Birth date. The century is a guess: a NIK stores only two year digits."""
    sex: Literal["male", "female"] = field(repr=False)
    serial: str = field(repr=False)


def parse_nik(value: str, *, today: date | None = None) -> Nik | None:
    """Parse a 16-digit NIK, or return ``None`` if its structure is impossible.

    An unknown region code does not cause a rejection, because old NIKs keep the
    code that was in force when they were issued. Check ``region_match`` instead.
    """
    number = digits(value)
    if len(number) != 16 or number[12:] == "0000":
        return None
    day, month, year = int(number[6:8]), int(number[8:10]), int(number[10:12])
    sex: Literal["male", "female"] = "female" if day > 40 else "male"
    if day > 40:
        day -= 40
    birth = _birth_date(day, month, year, today or date.today())
    if birth is None:
        return None

    region = number[:6]
    match: RegionMatch = "unknown"
    if region in SUBDISTRICTS:
        match = "subdistrict"
    elif region[:4] in DISTRICTS:
        match = "district"
    elif region[:2] in PROVINCES:
        match = "province"
    return Nik(number, region, match, birth, sex, number[12:])


def _birth_date(day: int, month: int, year: int, today: date) -> date | None:
    for century in (2000, 1900):
        try:
            candidate = date(century + year, month, day)
        except ValueError:
            continue
        if candidate <= today:
            return candidate
    return None


def luhn_valid(number: str) -> bool:
    """Check a digit string with the Luhn (mod 10) algorithm."""
    total = 0
    for index, char in enumerate(reversed(number)):
        digit = int(char)
        if index % 2:
            digit = digit * 2 - 9 if digit > 4 else digit * 2
        total += digit
    return total % 10 == 0


def npwp_checksum_valid(value: str) -> bool:
    """Check digit 9 of a 15-digit NPWP, or of its 16-digit form with leading 0.

    The Luhn rule is a widely used community finding, not a published DJP
    specification. Treat a failure as weak evidence, never as proof.
    """
    number = digits(value)
    if len(number) == 16 and number[0] == "0":
        number = number[1:]
    return len(number) == 15 and number[:9] != "0" * 9 and luhn_valid(number[:9])


def normalize_npwp(value: str) -> str | None:
    """Return the 16-digit form of an NPWP (PMK 112/2022), or ``None``."""
    number = digits(value)
    if len(number) == 15:
        return "0" + number
    return number if len(number) == 16 else None


def normalize_mobile(value: str) -> str | None:
    """Return an Indonesian mobile number in E.164 form, or ``None``."""
    number = digits(value)
    if number.startswith("62"):
        number = number[2:]
    number = number.removeprefix("0")
    return "+62" + number if _MOBILE.fullmatch(number) else None
