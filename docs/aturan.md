# Dasar aturan

Halaman ini mencatat asal setiap aturan deteksi dan seberapa kuat sumbernya. Diperiksa 27 Desember 2026. **Ini bukan nasihat hukum.**

Tingkat sumber: **resmi** = teks peraturan atau penjelasannya dibaca langsung; **sekunder** = diketahui dari pihak lain yang mengutip atau merangkum; **praktik** = kebiasaan teknis tanpa dokumen resmi yang kami temukan.

## Format nomor

| Aturan | Sumber | Tingkat |
|---|---|---|
| NIK 16 digit: 6 digit kode wilayah, 6 digit tanggal lahir (perempuan +40), 4 digit nomor urut | PP 37/2007 Pasal 37, dikutip [NU Online](https://nu.or.id/nasional/tahukah-anda-arti-16-digit-nomor-ktp-yoXKi) | Sekunder |
| Kode wilayah kecamatan | Kepmendagri 300.2.2-2138/2025, lewat [cahyadsn/wilayah](https://github.com/cahyadsn/wilayah) | Sekunder |
| Wajib pajak orang pribadi penduduk memakai NIK sebagai NPWP; lainnya memakai NPWP 16 digit | [PMK 112/PMK.03/2022](https://jdih.kemenkeu.go.id/download/a7c0b23a-a5ac-482f-a89e-94a3d7eff74d/112~PMK.03~2022Per.pdf) Pasal 2 ayat (1) | Resmi |
| NPWP 15 digit = NPWP 16 digit tanpa angka 0 di depan | PMK 112/PMK.03/2022 | Resmi |
| NITKU 22 digit = 16 digit NPWP pusat + 6 digit nomor urut | [FAQ NITKU DJP](https://www.pajak.go.id/index.php/system/files/2023-12/FAQ%20Terkait%20NITKU.pdf), lewat cuplikan pencarian | Sekunder |
| Digit ke-9 NPWP lama adalah digit pemeriksa Luhn | [python-stdnum](https://github.com/arthurdejong/python-stdnum/blob/master/stdnum/id/npwp.py), [Business::ID::NPWP](https://metacpan.org/pod/Business::ID::NPWP) | Praktik |
| Nomor seluler: `8`, lalu `1–3` atau `5–9`, total 9–12 digit setelah +62 | Metadata [libphonenumber](https://github.com/google/libphonenumber) | Praktik |

## Akibatnya pada desain

- **Kode wilayah yang tidak dikenal hanya menurunkan skor.** NIK tidak berubah ketika daerahnya dimekarkan, sedangkan daftar kode hanya memuat wilayah terbaru.
- **Kegagalan digit pemeriksa NPWP bukan alasan penolakan**, karena rumusnya tidak kami temukan dalam dokumen DJP.
- **NPWP yang berbentuk NIK dilaporkan sebagai NIK**, sesuai PMK 112/2022.
- NPWP 16 digit yang tidak diawali 0 dan bukan NIK hanya dikenali jika ada label NPWP, karena struktur dalamnya tidak kami ketahui.
- Abad kelahiran pada `parse_nik` adalah tebakan, karena NIK hanya menyimpan dua digit tahun.

## Kaitan dengan pelindungan data pribadi

Dibaca langsung dari [UU 27/2022](https://jdih.kemenkeu.go.id/download/46c17b53-4a45-411c-9b76-c6799e5769fc/UU_Nomor_27_Tahun_2022%20Perlindungan%20Data%20Pribadi.pdf):

- **Pasal 4 ayat (3) huruf f** memasukkan data yang dikombinasikan untuk mengidentifikasi seseorang ke data pribadi umum. Penjelasannya menyebut **nomor telepon seluler** sebagai contoh. NIK dan NPWP tidak disebut namanya di pasal itu; menggolongkannya sebagai pengenal pribadi adalah penafsiran kami.
- **Pasal 35** mewajibkan pengendali data menerapkan langkah teknis operasional untuk melindungi data pribadi.
- **Pasal 36** mewajibkan menjaga kerahasiaan, dan **Pasal 39** mewajibkan mencegah akses tidak sah.

Menyamarkan data di log dapat menjadi salah satu langkah teknis itu, tetapi tidak menggantikan kewajiban lain.

**PP 33/2026** tentang peraturan pelaksanaan UU PDP berlaku 16 Januari 2027 menurut [RSM Indonesia](https://www.rsm.global/indonesia/en/node/439). Teks lengkapnya belum kami baca, jadi nirnama tidak membuat klaim apa pun tentang isinya, termasuk soal anonimisasi atau pseudonimisasi.

Menemukan kekeliruan? Buka issue dengan tautan ke sumber resminya.
