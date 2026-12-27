"""Presidio integration. Install with ``pip install "nirnama[presidio]"``."""

from __future__ import annotations

from typing import Any

from presidio_analyzer import AnalysisExplanation, LocalRecognizer, RecognizerResult

from .detector import Entity, detect

ENTITY_NAMES = {
    Entity.NIK: "ID_NIK",
    Entity.NPWP: "ID_NPWP",
    Entity.NITKU: "ID_NITKU",
    Entity.PHONE: "ID_MOBILE_PHONE",
}


class NirnamaRecognizer(LocalRecognizer):  # type: ignore[misc]
    """Report nirnama findings as Presidio results.

    Presidio runs a recognizer only for its own language, so register one
    instance for every language you analyze.
    """

    def __init__(self, supported_language: str = "en", min_score: float = 0.3) -> None:
        self.min_score = min_score
        super().__init__(
            supported_entities=list(ENTITY_NAMES.values()),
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
        for finding in detect(text, min_score=self.min_score):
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
