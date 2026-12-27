# Berkontribusi

**Jangan pernah mengirim NIK, NPWP, atau nomor HP milik orang sungguhan**, termasuk di issue. Ganti digitnya dengan angka buatan yang strukturnya sama.

Kontribusi yang paling membantu: contoh teks yang terlewat atau salah tangkap, karena tolok ukur kami masih sintetis.

```console
pip install -e ".[dev]"
ruff check . && ruff format --check . && mypy && pytest
python benchmarks/run.py
```

- Setiap perubahan aturan perlu tes dan sumber di `docs/aturan.md`.
- Tes Presidio dilewati jika Presidio belum terpasang.
- Kode wilayah diperbarui lewat `scripts/update_regions.py`; jangan edit `_regions.py` langsung.
- Pemakaian AI boleh, asalkan Anda memahami dan sudah menguji perubahannya. Versi awal proyek ini ditulis dengan bantuan AI.
