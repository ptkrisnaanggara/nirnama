import pytest

from nirnama import detect, mask

KEY = b"kunci-rahasia-untuk-pengujian"
TEXT = "NIK 3171011708450001, HP 0812-3456-7890."


def test_label() -> None:
    assert mask(TEXT) == "NIK [NIK], HP [PHONE]."


def test_partial_keeps_punctuation() -> None:
    assert mask(TEXT, style="partial") == "NIK ************0001, HP ****-****-7890."


def test_hash_is_stable_across_notations_and_depends_on_key() -> None:
    one = mask("HP 0812-3456-7890", style="hash", key=KEY)
    assert one == mask("HP +6281234567890", style="hash", key=KEY)
    assert one != mask("HP 0812-3456-7890", style="hash", key=KEY + b"2")
    assert "7890" not in one


@pytest.mark.parametrize("key", [None, b"", b"pendek"])
def test_hash_refuses_weak_keys(key: bytes | None) -> None:
    with pytest.raises(ValueError, match="secret key"):
        mask("tanpa data", style="hash", key=key)


def test_unknown_style() -> None:
    with pytest.raises(ValueError, match="unknown style"):
        mask(TEXT, style="rot13")  # type: ignore[arg-type]


@pytest.mark.parametrize("style", ["label", "partial"])
def test_masked_text_has_nothing_left(style: str) -> None:
    assert detect(mask(TEXT, style=style)) == []  # type: ignore[arg-type]


def test_text_without_findings_is_unchanged() -> None:
    assert mask("Halo dunia 👋") == "Halo dunia 👋"
