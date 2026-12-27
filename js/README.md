# nirnama

Detect and mask Indonesian personal identifiers in text and logs: NIK, KK, NPWP, NITKU, NIP, NISN, BPJS, passport, mobile, email, payment card, bank account and (on request) IP addresses. No dependencies, no network access.

```js
import { detect, mask } from 'nirnama';
import { pseudonymize } from 'nirnama/node'; // Node.js only

mask('NIK 3171011708450001, HP 0812-3456-7890'); // 'NIK [NIK], HP [PHONE]'
mask('HP 0812-3456-7890', { style: 'partial' }); // 'HP ****-****-7890'
pseudonymize('HP 0812-3456-7890', { key: process.env.NIRNAMA_KEY }); // 16+ byte secret

for (const f of detect('NIK 3171011708450001')) {
  console.log(f.entity, f.start, f.end, f.score, f.reason); // f.value holds the identifier
}
```

Status: alpha. Scores are heuristics, and some identifiers will be missed. Using nirnama does not by itself make a system compliant with data protection law.

[Dokumentasi lengkap (Bahasa Indonesia)](https://github.com/ptkrisnaanggara/nirnama#readme) · [Source](https://github.com/ptkrisnaanggara/nirnama) · MIT
