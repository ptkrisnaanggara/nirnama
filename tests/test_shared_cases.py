"""The reference must reproduce the cases that every port is tested against."""

import json
from datetime import date
from pathlib import Path

from nirnama import (
    detect,
    mask,
    normalize_mobile,
    normalize_npwp,
    npwp_checksum_valid,
    parse_nik,
)

SPEC = json.loads((Path(__file__).parents[1] / "spec" / "cases.json").read_text(encoding="utf-8"))


def test_shared_cases() -> None:
    key = SPEC["hash_key"].encode()
    for case in SPEC["cases"]:
        text = case["text"]
        options = {"entities": case["entities"], "min_score": case["min_score"]}
        findings = [
            {
                "entity": f.entity.value,
                "value": f.value,
                "normalized": f.normalized,
                "score": f.score,
                "reason": f.reason,
            }
            for f in detect(text, **options)
        ]
        assert findings == case["findings"], text
        assert mask(text, **options) == case["label"], text
        assert mask(text, style="partial", **options) == case["partial"], text
        assert mask(text, style="hash", key=key, **options) == case["hash"], text


def test_shared_niks() -> None:
    today = date.fromisoformat(SPEC["today"])
    for case in SPEC["niks"]:
        nik = parse_nik(case["value"], today=today)
        parsed = nik and {
            "region_code": nik.region_code,
            "region_match": nik.region_match,
            "birth_date": nik.birth_date.isoformat(),
            "sex": nik.sex,
            "serial": nik.serial,
        }
        assert parsed == case["parsed"], case["value"]


def test_shared_numbers() -> None:
    for case in SPEC["numbers"]:
        value = case["value"]
        assert normalize_mobile(value) == case["mobile"], value
        assert normalize_npwp(value) == case["npwp"], value
        assert npwp_checksum_valid(value) == case["npwp_checksum"], value
