# Berkontribusi

**Jangan pernah mengirim NIK, nomor HP, email, atau data lain milik orang sungguhan**, termasuk di issue. Ganti digitnya dengan angka buatan yang strukturnya sama.

Kontribusi yang paling membantu: contoh teks yang terlewat atau salah tangkap, karena tolok ukur kami masih sintetis.

```console
pip install -e ".[dev]"
ruff check . && ruff format --check . && mypy && pytest
python benchmarks/run.py
```

Tes untuk bahasa lain:

```console
cd js && node --test
php php/tests/run.php
cd go && go test ./...
```

- **Python adalah acuan.** Ubah aturan di Python dulu, jalankan `PYTHONPATH=src python scripts/sync_ports.py`, lalu sesuaikan JavaScript, PHP, dan Go sampai tesnya lolos. Jangan edit file yang bertanda "Code generated".
- Setiap perubahan aturan perlu tes dan sumber di `docs/aturan.md`.
- Tes Presidio dilewati jika Presidio belum terpasang.
- Kode wilayah diperbarui lewat `scripts/update_regions.py`; lalu jalankan `sync_ports.py`.
- Pemakaian AI boleh, asalkan Anda memahami dan sudah menguji perubahannya. Versi awal proyek ini ditulis dengan bantuan AI.
