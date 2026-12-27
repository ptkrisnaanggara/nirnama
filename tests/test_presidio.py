import pytest

pytest.importorskip("presidio_analyzer")

import spacy
from presidio_analyzer import AnalyzerEngine, RecognizerRegistry
from presidio_analyzer.nlp_engine import SpacyNlpEngine

from nirnama.presidio import NirnamaRecognizer


class BlankEngine(SpacyNlpEngine):  # type: ignore[misc]
    """An Indonesian tokenizer without a downloaded model."""

    def __init__(self) -> None:
        super().__init__(models=[{"lang_code": "id", "model_name": "blank"}])
        self.nlp = {"id": spacy.blank("id")}

    def load(self) -> None:
        pass


def test_analyzer_engine_end_to_end() -> None:
    registry = RecognizerRegistry(supported_languages=["id"])
    registry.add_recognizer(NirnamaRecognizer(supported_language="id"))
    analyzer = AnalyzerEngine(
        registry=registry, nlp_engine=BlankEngine(), supported_languages=["id"]
    )
    text = "NIK 3171011708450001, NPWP 01.312.166.0-091.000, HP 081234567890"
    results = analyzer.analyze(text, language="id", return_decision_process=True)
    assert {(r.entity_type, text[r.start : r.end]) for r in results} == {
        ("ID_NIK", "3171011708450001"),
        ("ID_NPWP", "01.312.166.0-091.000"),
        ("ID_MOBILE_PHONE", "081234567890"),
    }
    only = analyzer.analyze(text, language="id", entities=["ID_NIK"])
    assert [r.entity_type for r in only] == ["ID_NIK"]


def test_ip_is_opt_in() -> None:
    assert "IP_ADDRESS" not in NirnamaRecognizer().supported_entities
    recognizer = NirnamaRecognizer(detect_entities=["IP"])
    assert recognizer.supported_entities == ["IP_ADDRESS"]
    assert [r.entity_type for r in recognizer.analyze("203.0.113.7", [])] == ["IP_ADDRESS"]
