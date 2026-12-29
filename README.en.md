# nirnama

**Detect and mask Indonesian personal identifiers in text and logs:** national ID (NIK), family card (KK), tax ID (NPWP, NITKU), civil servant (NIP), student (NISN), social security (BPJS) and passport numbers, plus mobile numbers, emails, payment cards, bank accounts and IP addresses. Available for Python, JavaScript/TypeScript, PHP and Go.

**[Try the demo in your browser](https://ptkrisnaanggara.github.io/nirnama/)** (page in Indonesian). Your text is not sent anywhere.

[Bahasa Indonesia](README.md) (full documentation)

The name joins Indonesian *nir* (without) and *nama* (name).

```python
from nirnama import detect, mask

mask("NIK 3171011708450001, HP 0812-3456-7890")  # 'NIK [NIK], HP [PHONE]'
```

```console
pip install nirnama
nirnama scan logs/            # checks contents and file names; exit code 1 if anything is found
nirnama mask app.log > safe.log
```

| Language | Requires | Install | Example |
|---|---|---|---|
| Python | 3.10+ | `pip install nirnama` | `mask(text)` |
| JavaScript/TypeScript | Node.js 20+ or a browser | `npm install nirnama` | `mask(text)` |
| PHP | 8.1+ | `composer require ptkrisnaanggara/nirnama` | `Nirnama::mask($text)` |
| Go | 1.21+ | `go get github.com/ptkrisnaanggara/nirnama/go` | `nirnama.Mask(text)` |

All four must give identical results: CI runs them against the same [shared cases](spec/cases.json). The command line and Presidio support are Python only.

- Uses region codes, birth dates and nearby words to tell a NIK from an order or tracking number.
- KK, NISN, BPJS, passport and bank account numbers need a nearby label. IP addresses are reported only when requested through `entities`.
- Runs locally with no required dependencies. Reports hide the original values by default.
- Ships a [Presidio](https://github.com/data-privacy-stack/presidio) recognizer: `nirnama.presidio.NirnamaRecognizer`.
- Keyed hashing gives HMAC-SHA256 pseudonyms. Unkeyed hashing is refused because NIKs can be brute-forced.

**Limits:** scores are heuristics, not probabilities. A match does not prove that a number was issued. Names, addresses, landlines and IPv6 are not detected. Using nirnama does not by itself make a system compliant with Indonesian data protection law.

License: [MIT](LICENSE).
