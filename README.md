# nirnama

**Temukan dan samarkan NIK, KK, NPWP, NIP, nomor BPJS, HP, email, dan data pribadi Indonesia lainnya di teks dan log.** Tersedia untuk Python, JavaScript/TypeScript, PHP, dan Go.

[![CI](https://github.com/ptkrisnaanggara/nirnama/actions/workflows/ci.yml/badge.svg)](https://github.com/ptkrisnaanggara/nirnama/actions/workflows/ci.yml) ![Lisensi MIT](https://img.shields.io/badge/lisensi-MIT-2ea44f) ![Status alfa](https://img.shields.io/badge/status-alfa-orange)

**[Coba demonya di browser](https://ptkrisnaanggara.github.io/nirnama/)**. Teks Anda tidak dikirim ke mana pun.

[English](https://github.com/ptkrisnaanggara/nirnama/blob/main/README.en.md) · [Dasar aturan](https://github.com/ptkrisnaanggara/nirnama/blob/main/docs/aturan.md) · [Kontribusi](https://github.com/ptkrisnaanggara/nirnama/blob/main/CONTRIBUTING.md) · [Keamanan](https://github.com/ptkrisnaanggara/nirnama/blob/main/SECURITY.md) · [Riwayat perubahan](https://github.com/ptkrisnaanggara/nirnama/blob/main/CHANGELOG.md)

Data pribadi sering ikut tercatat di log, ekspor data, dan prompt AI. nirnama menemukannya dan menggantinya sebelum data itu berpindah tangan.

```console
$ echo "NIK 3171011708450001, HP 0812-3456-7890" | nirnama mask
NIK [NIK], HP [PHONE]
```

Namanya gabungan *nir* (tanpa) dan *nama*. Semua nomor di dokumentasi ini adalah contoh buatan.

## Kenapa nirnama

- **Paham format Indonesia.** Kode wilayah, tanggal lahir, dan kata di sekitarnya membantu membedakan NIK dari nomor resi atau pesanan.
- **Data tetap di komputer Anda.** nirnama tidak membuka koneksi jaringan, tidak mengirim telemetri, dan tidak punya dependensi wajib.
- **Tidak ikut membocorkan.** Laporan menyembunyikan nilai asli, kecuali Anda memintanya.
- **Aturannya bisa diperiksa.** Setiap aturan deteksi dicatat bersama sumber dan [tingkat kekuatannya](https://github.com/ptkrisnaanggara/nirnama/blob/main/docs/aturan.md).

## Yang dideteksi

| Data | Kode | Contoh |
|---|---|---|
| Nomor Induk Kependudukan | `NIK` | `3171011708450001` |
| Nomor Pokok Wajib Pajak, 15 dan 16 digit | `NPWP` | `01.312.166.0-091.000` |
| Nomor Identitas Tempat Kegiatan Usaha | `NITKU` | `0013121660091000000000` |
| Nomor HP | `PHONE` | `0812-3456-7890`, `+62 812 3456 7890` |
| Email | `EMAIL` | `budi@contoh.id` |
| NIP PNS dan NI PPPK | `NIP` | `198508172010011001` |
| Kartu kredit dan debit | `CARD` | `4111 1111 1111 1111` |
| Nomor Kartu Keluarga | `KK` * | `KK 3171010101200001` |
| BPJS Kesehatan (13 digit) dan Ketenagakerjaan (11 digit) | `BPJS` * | `BPJS 0001234567890` |
| Nomor Induk Siswa Nasional | `NISN` * | `NISN 0061234567` |
| Paspor | `PASSPORT` * | `paspor X1234567` |
| Rekening bank | `BANK_ACCOUNT` * | `rek BCA 1234567890` |
| Alamat IPv4 | `IP` ** | `203.0.113.7` |

\* Hanya dikenali jika ada kata penanda di dekatnya, seperti "KK", "BPJS", atau "rek", karena bentuk nomornya terlalu umum.

\** Mati secara bawaan karena log server penuh alamat IP. Pilih sendiri lewat `entities`, misalnya `detect(teks, entities=["IP"])`.

Orang pribadi penduduk Indonesia memakai NIK sebagai NPWP, sehingga nomor seperti itu dilaporkan sebagai `NIK`. Nomor KK tanpa penanda juga bisa terlapor sebagai `NIK` karena susunannya mirip.

## Pasang

| Bahasa | Butuh | Cara pasang |
|---|---|---|
| Python | 3.10+ | `pip install nirnama` |
| JavaScript/TypeScript | Node.js 20+ | `npm install nirnama` |
| PHP | 8.1+ | `composer require ptkrisnaanggara/nirnama` |
| Go | 1.21+ | `go get github.com/ptkrisnaanggara/nirnama/go` |

Tidak ada versi yang punya dependensi wajib. **Semua bahasa harus memberi hasil yang sama:** CI menguji keempatnya dengan [kasus yang sama](https://github.com/ptkrisnaanggara/nirnama/blob/main/spec/cases.json), dengan Python sebagai acuan. Perintah terminal dan integrasi Presidio hanya ada di Python.

## Mulai cepat

### Python

```python
from nirnama import detect, mask

teks = "NPWP 01.312.166.0-091.000, WA +62 812 3456 7890"

mask(teks)  # 'NPWP [NPWP], WA [PHONE]'
mask(teks, style="partial")  # 'NPWP **.***.***.*-**1.000, WA +** *** **** 7890'

for temuan in detect(teks):
    print(temuan.entity, temuan.start, temuan.end, temuan.score, temuan.reason)
```

### JavaScript dan TypeScript

```js
import { detect, mask } from 'nirnama';
import { pseudonymize } from 'nirnama/node'; // khusus Node.js

mask('NIK 3171011708450001'); // 'NIK [NIK]'
mask('HP 0812-3456-7890', { style: 'partial' }); // 'HP ****-****-7890'
pseudonymize('HP 0812-3456-7890', { key: process.env.NIRNAMA_KEY });
```

Modul utamanya tidak memakai API khusus Node.js, sehingga bisa dipakai di browser.

### PHP

```php
use Nirnama\Nirnama;

Nirnama::mask('NIK 3171011708450001'); // 'NIK [NIK]'
Nirnama::mask('HP 0812-3456-7890', style: 'partial'); // 'HP ****-****-7890'
Nirnama::detect($teks, entities: ['NIK'], minScore: 0.3);
```

### Go

```go
import nirnama "github.com/ptkrisnaanggara/nirnama/go"

nirnama.Mask("NIK 3171011708450001")        // "NIK [NIK]"
nirnama.MaskPartial("HP 0812-3456-7890")    // "HP ****-****-7890"
nirnama.Detect(teks, nirnama.WithMinScore(0.3))
```

### Terminal (Python)

```console
nirnama scan logs/                   # laporkan temuan
nirnama scan --format json app.log   # satu objek JSON per baris
nirnama mask app.log > aman.log      # tulis salinan yang sudah disamarkan
```

`scan` keluar dengan kode 0 jika bersih, 1 jika ada temuan, dan 2 jika gagal, sehingga bisa dipakai di CI.

`scan` juga memeriksa nama file dan folder di dalam lokasi yang dipindai, termasuk untuk file biner seperti PDF yang isinya dilewati. Pada format JSON, temuan di nama file punya `line` dan `column` bernilai `null`. Nomor di nama file ikut disamarkan dalam laporan, kecuali dengan `--show-values`. `mask` hanya mengubah isi, bukan nama file.

### Presidio (Python)

[Presidio](https://github.com/data-privacy-stack/presidio) adalah alat deteksi data pribadi yang banyak dipakai. nirnama menambahkan dukungan Indonesia lewat satu recognizer. Pasang dengan `pip install "nirnama[presidio]"` (Python 3.11+):

```python
from presidio_analyzer import AnalyzerEngine
from nirnama.presidio import NirnamaRecognizer

analyzer = AnalyzerEngine()
analyzer.registry.add_recognizer(NirnamaRecognizer(supported_language="en"))
analyzer.analyze("NIK 3171011708450001", language="en")
```

Nama entitas Indonesia berawalan `ID_`, misalnya `ID_NIK` dan `ID_MOBILE_PHONE`. Email, kartu, dan IP memakai nama milik Presidio: `EMAIL_ADDRESS`, `CREDIT_CARD`, dan `IP_ADDRESS`. Pilih datanya dengan `detect_entities`. `supported_language` harus sama dengan bahasa di `analyze`. Recognizer ini juga meneruskan temuan lemah (skor 0,3 ke atas); saring dengan `min_score` atau `score_threshold` milik Presidio.

## Gaya penyamaran

| Gaya | Hasil | Kapan dipakai |
|---|---|---|
| `label` (bawaan) | `[NIK]` | Pilihan paling aman; tidak ada digit yang tersisa |
| `partial` | `************0001`, `b***@contoh.id` | Petugas perlu mencocokkan empat karakter terakhir |
| `hash` | `[NIK:9f2c…]` | Perlu melacak orang yang sama tanpa melihat nomornya |

`hash` memakai HMAC-SHA256 dan wajib diberi kunci rahasia minimal 16 byte, karena NIK tanpa kunci bisa ditebak satu per satu:

```console
NIRNAMA_KEY="$(cat kunci.txt)" nirnama mask --style hash app.log
```

Hasil `partial` dan `hash` masih bisa tergolong data pribadi.

## Skor

Setiap temuan punya skor 0–1. Skor ini aturan praktis, **bukan peluang statistik**.

| Contoh | Skor |
|---|---:|
| Struktur NIK cocok sampai kecamatan, ada label | 0,97 |
| Sama, tanpa label | 0,75 |
| Sama, didahului "no resi" | 0,35 |
| 15 digit tanpa tanda baca dan tanpa label | paling tinggi 0,35 |

Batas bawaannya 0,5. Turunkan batas skornya (`min_score`, `minScore`, atau `WithMinScore`) ke sekitar 0,3 jika data yang lolos lebih merugikan daripada salah tangkap.

## Batasan

Baca bagian ini sebelum memakai nirnama di produksi.

- **Bisa ada yang lolos.** NPWP tanpa tanda baca dan tanpa label, misalnya di kolom CSV, terlewat pada batas bawaan. NIK yang didahului kata seperti "resi" atau "order" sengaja dilewati.
- **Nomor tanpa penanda terlewat.** Rekening, BPJS, NISN, dan paspor di kolom CSV tanpa kata penanda di dekatnya tidak dikenali.
- **Angka lain bisa ikut tertangkap.** Misalnya, nominal tanpa "Rp" setelah nama bank ("BRI total 2500000000") terbaca sebagai rekening.
- **Cakupannya terbatas.** Nama, alamat, telepon rumah, IPv6, dan teks dalam gambar tidak dideteksi.
- **Bukan alat verifikasi.** Struktur yang benar tidak membuktikan sebuah nomor pernah diterbitkan.
- **Bukan jaminan kepatuhan.** nirnama adalah alat bantu teknis. Memakainya tidak otomatis membuat sistem Anda patuh UU PDP.

## Hasil pengujian

Hasil `python benchmarks/run.py` pada 4.000 teks sintetis (seed 7):

| Entitas | Presisi nirnama | Recall nirnama | Presisi regex biasa | Recall regex biasa |
|---|---:|---:|---:|---:|
| NIK | 99,9% | 100,0% | 37,7% | 85,5% |
| NPWP | 100,0% | 86,0% | 66,0% | 84,4% |
| HP | 99,9% | 100,0% | 51,3% | 56,0% |

**Angka ini bukan akurasi di dunia nyata.** Teks ujinya dibuat oleh penulis aturan deteksinya, dan pembandingnya hanya regex sederhana. Jenis data lainnya belum diukur. Uji dulu pada data Anda sendiri.

## Kontribusi

Contoh teks yang terlewat atau salah tangkap paling membantu. **Jangan kirim data milik orang sungguhan.** Caranya ada di [CONTRIBUTING.md](https://github.com/ptkrisnaanggara/nirnama/blob/main/CONTRIBUTING.md).

## Lisensi

[MIT](https://github.com/ptkrisnaanggara/nirnama/blob/main/LICENSE). Kode wilayah berasal dari [cahyadsn/wilayah](https://github.com/cahyadsn/wilayah) (MIT); lihat [NOTICE](https://github.com/ptkrisnaanggara/nirnama/blob/main/NOTICE).
