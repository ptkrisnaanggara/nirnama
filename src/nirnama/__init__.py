"""Detect and mask Indonesian personal identifiers."""

from .detector import DEFAULT_ENTITIES, Entity, Finding, detect
from .identifiers import Nik, normalize_mobile, normalize_npwp, npwp_checksum_valid, parse_nik
from .masking import mask

__version__ = "0.2.0"

__all__ = [
    "DEFAULT_ENTITIES",
    "Entity",
    "Finding",
    "Nik",
    "__version__",
    "detect",
    "mask",
    "normalize_mobile",
    "normalize_npwp",
    "npwp_checksum_valid",
    "parse_nik",
]
