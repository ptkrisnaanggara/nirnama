"""Replace detected identifiers."""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import Iterable
from typing import Literal, get_args

from .detector import DEFAULT_MIN_SCORE, Entity, Finding, detect

Style = Literal["label", "partial", "hash"]
MIN_KEY_BYTES = 16


def mask(
    text: str,
    *,
    style: Style = "label",
    key: bytes | None = None,
    entities: Iterable[Entity | str] | None = None,
    min_score: float = DEFAULT_MIN_SCORE,
) -> str:
    """Return ``text`` with every detected identifier replaced.

    Styles:

    - ``label``: ``[NIK]``. Keeps nothing. This is the default.
    - ``partial``: keeps the last four digits, or the first letter and domain of an email.
    - ``hash``: ``[NIK:9f2c...]``, a keyed HMAC-SHA256 pseudonym. The same number
      always gets the same pseudonym for the same key, whatever its notation.

    ``partial`` and ``hash`` output can still count as personal data.
    """
    check_style(style, key)
    findings = detect(text, entities=entities, min_score=min_score)
    return apply(text, findings, style=style, key=key)


def check_style(style: str, key: bytes | None) -> None:
    """Raise ``ValueError`` for an unknown style or a missing or weak key."""
    if style not in get_args(Style):
        raise ValueError(f"unknown style {style!r}; use one of {', '.join(get_args(Style))}")
    # The space of possible NIKs is small enough to brute-force an unkeyed hash.
    if style == "hash" and (key is None or len(key) < MIN_KEY_BYTES):
        raise ValueError(f"style 'hash' needs a secret key of at least {MIN_KEY_BYTES} bytes")


def apply(
    text: str, findings: Iterable[Finding], *, style: Style = "label", key: bytes | None = None
) -> str:
    """Replace the given non-overlapping ``findings`` in ``text``."""
    check_style(style, key)
    parts: list[str] = []
    position = 0
    for finding in sorted(findings, key=lambda f: f.start):
        parts += [text[position : finding.start], _replacement(finding, style, key)]
        position = finding.end
    return "".join([*parts, text[position:]])


def _replacement(finding: Finding, style: Style, key: bytes | None) -> str:
    if style == "partial":
        return partial(finding)
    if style == "hash":
        message = f"{finding.entity}:{finding.normalized}".encode()
        return (
            f"[{finding.entity}:{hmac.new(key or b'', message, hashlib.sha256).hexdigest()[:16]}]"
        )
    return f"[{finding.entity}]"


def partial(finding: Finding) -> str:
    """Hide most of a finding's value, but keep enough to recognize it."""
    value = finding.value
    if finding.entity is Entity.EMAIL:
        name, domain = value.split("@")
        return f"{name[0] if len(name) > 1 else ''}***@{domain}"
    if finding.entity is Entity.IP:
        return ".".join([*value.split(".")[:2], "*", "*"])
    hidden = sum(char.isalnum() for char in value) - 4
    result = []
    for char in value:
        if char.isalnum() and hidden > 0:
            char, hidden = "*", hidden - 1
        result.append(char)
    return "".join(result)
