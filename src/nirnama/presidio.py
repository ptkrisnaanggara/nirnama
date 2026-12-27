"""Presidio integration. Install with ``pip install "nirnama[presidio]"``."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from presidio_analyzer import AnalysisExplanation, LocalRecognizer, RecognizerResult

from .detector import DEFAULT_ENTITIES, Entity, detect

ENTITY_NAMES = {
    Entity.NIK: "ID_NIK",
    Entity.KK: "ID_KK",
    Entity.NPWP: "ID_NPWP",
    Entity.NITKU: "ID_NITKU",
    Entity.NIP: "ID_NIP",
    Entity.NISN: "ID_NISN",
    Entity.BPJS: "ID_BPJS",
    Entity.PASSPORT: "ID_PASSPORT",
    Entity.PHONE: "ID_MOBILE_PHONE",
    Entity.BANK_ACCOUNT: "ID_BANK_ACCOUNT",
    # Presidio's own names, so that results merge with its built-in recognizers.
    Entity.EMAIL: "EMAIL_ADDRESS",
    Entity.CARD: "CREDIT_CARD",
    Entity.IP: "IP_ADDRESS",
}


class NirnamaRecognizer(LocalRecognizer):  # type: ignore[misc]
    """Report nirnama findings as Presidio results.

    Presidio runs a recognizer only for its own language, so register one
    instance for every language you analyze. ``detect_entities`` selects what
    nirnama looks for; the default is everything except IP addresses.
    """

    def __init__(
        self,
        supported_language: str = "en",
        min_score: float = 0.3,
        detect_entities: Iterable[Entity | str] | None = None,
    ) -> None:
        self.min_score = min_score
        chosen = DEFAULT_ENTITIES if detect_entities is None else map(Entity, detect_entities)
        self.detect_entities = frozenset(chosen)
        super().__init__(
            supported_entities=[n for e, n in ENTITY_NAMES.items() if e in self.detect_entities],
            supported_language=supported_language,
            name="NirnamaRecognizer",
        )

    def load(self) -> None:
        """Nothing to load."""

    def analyze(
        self, text: str, entities: list[str], nlp_artifacts: Any = None
    ) -> list[RecognizerResult]:
        """Return a result for every finding whose entity was requested."""
        results = []
        for finding in detect(text, entities=self.detect_entities, min_score=self.min_score):
            name = ENTITY_NAMES[finding.entity]
            if entities and name not in entities:
                continue
            explanation = AnalysisExplanation(
                recognizer=self.name,
                original_score=finding.score,
                textual_explanation=finding.reason,
            )
            results.append(
                RecognizerResult(
                    entity_type=name,
                    start=finding.start,
                    end=finding.end,
                    score=finding.score,
                    analysis_explanation=explanation,
                    recognition_metadata={
                        RecognizerResult.RECOGNIZER_NAME_KEY: self.name,
                        RecognizerResult.RECOGNIZER_IDENTIFIER_KEY: self.id,
                    },
                )
            )
        return results
