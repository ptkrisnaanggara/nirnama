# Changelog

Format: [Keep a Changelog](https://keepachangelog.com/). Versioning: [SemVer](https://semver.org/).

## [0.2.0] - 2026-12-27

### Added

- Detection of email addresses, civil servant numbers (`NIP`, including PPPK) and payment cards (`CARD`).
- Detection of family card (`KK`), `BPJS`, `NISN`, `PASSPORT` and `BANK_ACCOUNT` numbers when a label is nearby.
- Opt-in detection of IPv4 addresses (`IP`).
- `DEFAULT_ENTITIES` in Python and JavaScript, and `detect_entities` for the Presidio recognizer.

### Changed

- **A 16-digit number labelled "KK" or "kartu keluarga" is now reported as `KK`, not `NIK`.** Its label and its `hash` output change, and `entities=["NIK"]` no longer returns it.
- **More data is masked by default.** Pass `entities` to keep the 0.1.0 selection: `NIK`, `KK`, `NPWP`, `NITKU`, `PHONE`.

## [0.1.0] - 2026-12-27

### Added

- Detection of NIK, NPWP, NITKU and Indonesian mobile numbers with heuristic scores.
- Masking styles `label`, `partial` and `hash` (keyed HMAC-SHA256).
- `nirnama scan` and `nirnama mask` commands.
- Presidio recognizer.
- Synthetic benchmark with a plain-regex baseline.
- JavaScript/TypeScript, PHP and Go ports, checked against shared cases generated from Python.
