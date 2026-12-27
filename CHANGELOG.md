# Changelog

Format: [Keep a Changelog](https://keepachangelog.com/). Versioning: [SemVer](https://semver.org/).

## [0.1.0] - 2026-12-27

### Added

- Detection of NIK, NPWP, NITKU and Indonesian mobile numbers with heuristic scores.
- Masking styles `label`, `partial` and `hash` (keyed HMAC-SHA256).
- `nirnama scan` and `nirnama mask` commands.
- Presidio recognizer.
- Synthetic benchmark with a plain-regex baseline.
- JavaScript/TypeScript, PHP and Go ports, checked against shared cases generated from Python.
