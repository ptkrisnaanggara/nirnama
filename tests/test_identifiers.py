from datetime import date

import pytest

from nirnama import normalize_mobile, normalize_npwp, npwp_checksum_valid, parse_nik

TODAY = date(2026, 12, 27)


def test_nik_parts() -> None:
    nik = parse_nik("3171011708450001", today=TODAY)
    assert nik is not None
    assert (nik.birth_date, nik.sex, nik.serial) == (date(1945, 8, 17), "male", "0001")
    assert nik.region_match == "subdistrict"


def test_nik_female_day_is_offset_by_40() -> None:
    nik = parse_nik("3171015708450001", today=TODAY)
    assert nik is not None
    assert (nik.birth_date, nik.sex) == (date(1945, 8, 17), "female")


def test_nik_century_never_gives_a_future_birth() -> None:
    recent = parse_nik("3171010101260001", today=TODAY)
    older = parse_nik("3171010101270001", today=TODAY)
    assert recent and recent.birth_date.year == 2026
    assert older and older.birth_date.year == 1927


@pytest.mark.parametrize(
    "value",
    [
        "317101170845000",  # 15 digits
        "3171013202450001",  # day 32
        "3171017202450001",  # day 72 - 40 = 32
        "3171010013450001",  # day 0
        "3171011713450001",  # month 13
        "3171012902230001",  # 29 February in a non-leap year
        "3171011708450000",  # serial starts at 0001
    ],
)
def test_impossible_nik(value: str) -> None:
    assert parse_nik(value, today=TODAY) is None


@pytest.mark.parametrize(
    ("value", "match"),
    [
        ("3171991708450001", "district"),
        ("3199011708450001", "province"),
        ("9901011708450001", "unknown"),
    ],
)
def test_unknown_region_is_reported_not_rejected(value: str, match: str) -> None:
    nik = parse_nik(value, today=TODAY)
    assert nik and nik.region_match == match


def test_nik_repr_hides_personal_data() -> None:
    nik = parse_nik("3171011708450001")
    assert "3171" not in repr(nik) and "1945" not in repr(nik)


def test_npwp() -> None:
    assert npwp_checksum_valid("01.312.166.0-091.000")
    assert npwp_checksum_valid("0013121660091000")
    assert not npwp_checksum_valid("01.312.166.1-091.000")
    assert not npwp_checksum_valid("000000000000000")
    assert normalize_npwp("01.312.166.0-091.000") == "0013121660091000"
    assert normalize_npwp("123") is None


@pytest.mark.parametrize(
    "value", ["081234567890", "+62 812-3456-7890", "6281234567890", "+62 (0)812 3456 7890"]
)
def test_mobile_notations_share_one_form(value: str) -> None:
    assert normalize_mobile(value) == "+6281234567890"


@pytest.mark.parametrize("value", ["0215551234", "0841234567", "0812345", "08123456789012"])
def test_not_mobile(value: str) -> None:
    assert normalize_mobile(value) is None
