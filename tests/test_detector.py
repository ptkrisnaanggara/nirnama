import itertools
import time

import pytest
from hypothesis import given
from hypothesis import strategies as st

from nirnama import Entity, detect


def found(text: str, **options: object) -> list[tuple[str, str]]:
    return [(str(f.entity), text[f.start : f.end]) for f in detect(text, **options)]  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("text", "entity", "value"),
    [
        ("NIK saya 3171011708450001.", "NIK", "3171011708450001"),
        ('{"nik":"3171011708450001"}', "NIK", "3171011708450001"),
        ("no_ktp=3171011708450001&x=1", "NIK", "3171011708450001"),
        ("NIK3171011708450001", "NIK", "3171011708450001"),
        ("Budi,3171011708450001,Jakarta", "NIK", "3171011708450001"),
        ("3171 0117 0845 0001", "NIK", "3171 0117 0845 0001"),
        ("317101-170845-0001", "NIK", "317101-170845-0001"),
        ("KTP:\n3171011708450001", "NIK", "3171011708450001"),
        ("NIK 9999999999999999 (salah ketik)", "NIK", "9999999999999999"),
        ("NPWP 3171011708450001", "NIK", "3171011708450001"),
        ("01.312.166.0-091.000", "NPWP", "01.312.166.0-091.000"),
        ("NPWP: 013121660091000", "NPWP", "013121660091000"),
        ("npwp 0013121660091000", "NPWP", "0013121660091000"),
        ("NPWP: 1000000000123456", "NPWP", "1000000000123456"),
        ("NITKU 0013121660091000000000", "NITKU", "0013121660091000000000"),
        ("cabang 3171011708450001000001", "NITKU", "3171011708450001000001"),
        ("hub 0812-3456-7890 ya", "PHONE", "0812-3456-7890"),
        ("(+62) 812 3456 7890", "PHONE", "(+62) 812 3456 7890"),
        ("https://wa.me/6281234567890", "PHONE", "6281234567890"),
        ("WA 81234567890", "PHONE", "81234567890"),
        ("081234567890 (WA)", "PHONE", "081234567890"),
    ],
)
def test_detects(text: str, entity: str, value: str) -> None:
    assert found(text) == [(entity, value)]


@pytest.mark.parametrize(
    "text",
    [
        "No. resi 3171011708450001",
        "kartu kredit 5105105105105100",
        "order 081234567890",
        "commit a3171011708450001f",
        "ts=1700000000000",
        "faktur pajak 010.000-24.12345678",
        "Rp 3.171.011.708.450.001",
        "koordinat 106.812345678901",
        "2026-12-27 08:12:34",
        "telepon kantor 021-5551234",
        "",
    ],
)
def test_ignores(text: str) -> None:
    assert found(text) == []


def test_label_belongs_to_the_nearest_number_only() -> None:
    text = "NIK 3171011708450001 resi 3171011708450002"
    assert found(text) == [("NIK", "3171011708450001")]


def test_several_entities_in_order() -> None:
    text = "NIK 3171011708450001, NPWP 01.312.166.0-091.000, HP 081234567890"
    assert [entity for entity, _ in found(text)] == ["NIK", "NPWP", "PHONE"]
    assert [entity for entity, _ in found(text, entities=["PHONE"])] == ["PHONE"]
    assert [entity for entity, _ in found(text, entities=[Entity.NIK])] == ["NIK"]


def test_min_score() -> None:
    text = "kode 3199011708450001"  # known province, unknown district, no label
    assert found(text) == []
    assert found(text, min_score=0.3) == [("NIK", "3199011708450001")]
    with pytest.raises(ValueError, match="between 0 and 1"):
        detect(text, min_score=2)


def test_repr_hides_the_value() -> None:
    assert "3171011708450001" not in repr(detect("NIK 3171011708450001"))


def test_normalized_is_notation_independent() -> None:
    first, second = detect("0812-3456-7890 / +62 812 3456 7890")
    assert first.normalized == second.normalized == "+6281234567890"


@given(st.text(alphabet="0123456789 .,-+()\nNIKnpwhres:", max_size=200))
def test_spans_are_valid_and_disjoint(text: str) -> None:
    findings = detect(text, min_score=0)
    for finding in findings:
        assert text[finding.start : finding.end] == finding.value
        assert 0 <= finding.score <= 1
    for left, right in itertools.pairwise(findings):
        assert left.end <= right.start


@pytest.mark.parametrize("unit", ["8 1", "0812 ", "3171 ", "1", "+62", "01.312.", "NIK "])
def test_hostile_input_stays_fast(unit: str) -> None:
    text = unit * (60_000 // len(unit))
    started = time.perf_counter()
    detect(text)
    assert time.perf_counter() - started < 5
