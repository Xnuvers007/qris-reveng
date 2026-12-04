# QRIS Forensic Inspector & Reverse Engineer API

[![Python 3.12+](https://img.shields.io/badge/Python-3.12%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Flask](https://img.shields.io/badge/Framework-Flask_3.x-000000?logo=flask&logoColor=white)](https://flask.palletsprojects.com/)
[![Vercel](https://img.shields.io/badge/Deploy-Vercel_Serverless-000000?logo=vercel&logoColor=white)](https://vercel.com/)
[![License: MIT](https://img.shields.io/badge/License-MIT-10B981.svg)](./LICENSE)
[![Author: Xnuvers007](https://img.shields.io/badge/Created_by-Xnuvers007-38BDF8?logo=github&logoColor=white)](https://github.com/Xnuvers007)

Aplikasi web dan REST API berbasis Python (**Flask**) untuk membongkar, memvalidasi, dan mengaudit struktur payload **QRIS (Quick Response Code Indonesian Standard)** mengacu pada spesifikasi **EMVCo MPM/CPM** serta pedoman teknis **Bank Indonesia / ASPI**. Dirancang siap *deploy* di **Vercel Serverless** dengan perlindungan keamanan menyeluruh dan antarmuka modern tanpa kerumitan.

> **Live Demo & API:** [QRIS Forensic Inspector — Reverse Engineer & Anti-Fraud](https://qris-henna.vercel.app/)  
> **Created by [Xnuvers007](https://github.com/Xnuvers007)**

---

## Daftar Isi

- [1. Fitur Utama](#1-fitur-utama)
- [2. Arsitektur & Alur Kerja](#2-arsitektur--alur-kerja)
- [3. Struktur Direktori](#3-struktur-direktori)
- [4. Menjalankan Secara Lokal](#4-menjalankan-secara-lokal)
- [5. Deploy ke Vercel](#5-deploy-ke-vercel)
- [6. Dokumentasi REST API](#6-dokumentasi-rest-api)
- [7. Lapisan Keamanan (Security Hardening)](#7-lapisan-keamanan-security-hardening)
- [8. Batasan Teknis Standar QRIS](#8-batasan-teknis-standar-qris)
- [9. Pengujian Otomatis](#9-pengujian-otomatis)
- [10. Lisensi](#10-lisensi)
- [11. Daftar Referensi](#11-daftar-referensi)

---

## 1. Fitur Utama

### Empat Mode Input Fleksibel
- **Upload Gambar QRIS:** Mendukung klik pilih file, *Drag & Drop*, serta paste screenshot langsung dari clipboard (`Ctrl+V`) untuk format `PNG`, `JPEG`, `WEBP`, `GIF`, dan `BMP` (maksimal 5 MB).
- **Kamera Live & Foto Langsung (HP/Laptop):** Buka kamera langsung dari browser dengan *auto-scan* `BarcodeDetector` (saat didukung), tombol **Cekrek & Scan QRIS**, pemutar kamera depan/belakang, serta fallback kamera bawaan HP (`capture="environment"`).
- **URL Gambar Langsung:** Mendukung pengambilan gambar jarak jauh via `http://` atau `https://` (misal `.png`, `.jpg`, `.jpeg`, `.webp`, atau tautan gambar CDN publik) dengan proteksi anti-SSRF.
- **String Payload Mentah:** Tempel langsung string payload QRIS (`000201...`), payload Base64 mode pembeli (**EMVCo CPM**), maupun tautan QR non-pembayaran.

### Reverse Engineering Lengkap (EMVCo + BI/ASPI)
- **Identitas Merchant & Wilayah:** Mengekstrak Nama Merchant (`Tag 59`), Nama & Kota Lokal + Kode Bahasa ISO 639 (`Tag 64`), Kota/Lokasi (`Tag 60`), Kode Pos 5 digit beserta pemetaan Provinsi/Zona PT Pos Indonesia (`Tag 61`), dan Negara (`Tag 58`).
- **Identitas Nasional & Kategori Bisnis:** Mengekstrak NMID PTEN (`Tag 51.02`) beserta prefix seri (`ID10`/`ID20`), Skala Usaha (`UMI`, `UKE`, `UME`, `UBE`, `URE`, `PSO`, `BLU`, `DON`), dan Kategori Usaha ISO 18245 / MCC (`Tag 52`).
- **Penerbit / PJSP Acquirer (`Tag 26–51`):** Membongkar Domain/GUID (`00`), MPAN (`01`) + kode NNS Bank Indonesia (`93600xxx` bank, BPD, bank digital, e-wallet, hingga agregator), **Source of Fund (SoF)** (`0` Unspecified, `1` Debit, `2` Kredit, `3` Uang Elektronik), Account ID tanpa pemotongan digit pada format PJSP non-Luhn, serta Merchant ID (`02`).
- **Detail Transaksi & Keamanan Kriptografi:** Membedakan QRIS Statis (`01=11`) vs Dinamis (`01=12`), Mata Uang ISO 4217 (`Tag 53`), Nominal Kunci (`Tag 54`), Tip/Biaya (`Tag 55–57`), **Data Tambahan `Tag 62`** (Bill, No. HP, Store, Loyalty, Reference, Terminal ID Kasir, Tujuan, Permintaan Data Konsumen `A/M/E`, **NPWP / Merchant Tax ID `62.10`**, **Merchant Channel `62.11`**, dan sub-tag domestik `50–99`), PAN jaringan global (`Tag 02–25`), Ekstensi (`Tag 80–99`), validasi **CRC16-CCITT (`Tag 63`)**, serta tampilan pohon TLV rekursif (`--raw`).

### Anti-Fraud Cerdas & Minim *False Positive*
- **Status Risiko 3 Tingkat:**
  - `🟢 VALID`: Payload resmi valid secara teknis (termasuk QRIS UMKM berskala `UMI` yang sah, sehingga tidak memicu alarm palsu).
  - `🟡 PERLU VERIFIKASI`: Mendeteksi anomali seperti penyamaran nama bank/instansi/giveaway pada akun `UMI`, ketidakcocokan Kota (`Tag 60`) dengan zona Kode Pos (`Tag 61`), permintaan data pribadi `62.09`, statis bertag nominal, atau transaksi lintas negara.
  - `🔴 WASPADA TINGGI`: Mendeteksi **CRC16 tidak cocok** (indikasi edit/pemalsuan payload), TLV korup, hilangnya akun merchant, QRIS Mode Pembeli (**EMVCo CPM**) yang berbahaya bila dibagikan, atau tautan web/phishing (**Quishing** seperti unduhan `.APK`, *shortlink*, maupun tiruan domain bank/e-wallet).
- **Catatan Informasi Netral (`📌`):** Menyoroti konteks penggunaan *Payment Gateway / Aggregator* (seperti OrderKuota, OkeConnect, Fastpay/InterActive, Midtrans, Xendit, DOKU, dll.) serta skala `UMI` secara informatif.

---

## 2. Arsitektur & Alur Kerja

```mermaid
flowchart LR
    U[Browser / Client API] -->|"/"| CDN["Vercel Edge CDN (public/)"]
    U -->|"/api/analyze (Upload / URL / Text)"| API["Flask Serverless Function (api/index.py)"]
    API -->|"Validate URL (Anti-SSRF)"| NET["HTTPX Safe Fetch (public HTTP/HTTPS only)"]
    API -->|"Decode QR Image"| DEC["Pillow + zxing-cpp / OpenCV / Fallback"]
    NET --> DEC
    DEC --> ENG["QRIS Forensic Engine (api/qris_engine.py)"]
    API -->|"Payload String"| ENG
    ENG -->|"JSON Risk + TLV + PJSP"| U
```

1. **Vercel Edge CDN** melayani antarmuka statis (`public/index.html`, `styles.css`, `app.js`, `favicon.svg`) dengan latensi minimal tanpa *cold start*.
2. **Vercel Rewrite** pada `vercel.json` meneruskan permintaan `/api/*` ke `api/index.py` (aplikasi **Flask**).
3. **Decoding Gambar** menggunakan `Pillow` + `zxing-cpp` (paket *wheel* mandiri yang kompatibel langsung dengan Vercel Python tanpa `apt-get install libzbar0`), dengan preprocessing 3 tahap (*quiet-zone* putih 24px, *grayscale autocontrast*, dan *binary threshold*).

---

## 3. Struktur Direktori

```text
qris-reveng/
├── api/
│   ├── index.py            # Core Flask app & shared route factory (local + fallback)
│   ├── analyze.py          # Endpoint Vercel Serverless /api/analyze
│   ├── health.py           # Endpoint Vercel Serverless /api/health
│   ├── docs.py             # Endpoint Vercel Serverless /api/docs
│   └── qris_engine.py      # Engine parsing EMVCo MPM/CPM, NNS, Kode Pos, Decoder QR, & Anti-SSRF
├── public/
│   ├── index.html          # Antarmuka web utama (SEO lengkap & dokumentasi API ringkas)
│   ├── styles.css          # Tema gelap modern & responsif
│   ├── app.js              # Logika frontend aman XSS (DOM builder murni, tanpa inline script)
│   ├── favicon.svg         # Ikon SVG aplikasi
│   ├── og-image.png        # Gambar pratinjau Open Graph / sosial media (1200x630)
│   ├── robots.txt          # Aturan indeks crawler mesin pencari
│   └── sitemap.xml         # Peta situs XML untuk SEO
├── tests/
│   └── test_qris_web.py    # Unit & integration test (parser, anti-FP, CPM, SSRF, upload, CSP)
├── .gitignore              # Pengecualian cache Python, venv, .env, & konfigurasi lokal Vercel
├── LICENSE                 # Lisensi MIT (Copyright 2026 Xnuvers007)
├── README.md               # Dokumentasi proyek, panduan deploy, dan daftar referensi
├── requirements.txt        # Dependensi Python (Flask, Pillow, httpx, zxing-cpp)
└── vercel.json             # Konfigurasi security headers Edge CDN
```

---

## 4. Menjalankan Secara Lokal

### Prasyarat
- **Python 3.12** atau lebih baru
- **Git** & **pip**

### Langkah Download dari GitHub & Eksekusi
```bash
# 1. Clone repository dari GitHub
git clone https://github.com/Xnuvers007/qris-reveng.git
cd qris-reveng

# 2. (Disarankan) Buat & aktifkan virtual environment
python -m venv .venv
# Windows PowerShell:
.venv\Scripts\Activate.ps1
# Linux / macOS:
# source .venv/bin/activate

# 3. Install dependensi
pip install -r requirements.txt

# 4. Jalankan server pengembangan lokal
python api/index.py
```
Buka browser ke `http://127.0.0.1:5000`.

> *(Alternatif tanpa Git: buka [https://github.com/Xnuvers007/qris-reveng](https://github.com/Xnuvers007/qris-reveng) &rarr; klik **Code** &rarr; **Download ZIP**, lalu ekstrak dan ikuti langkah 2–4 di dalam folder `qris-reveng`.)*

---

## 5. Deploy ke Vercel

[![Deploy with Vercel](https://vercel.com/button)](https://vercel.com/new/clone?repository-url=https%3A%2F%2Fgithub.com%2FXnuvers007%2Fqris-reveng)

1. Login ke [Dashboard Vercel](https://vercel.com) menggunakan akun GitHub Anda.
2. Klik **Add New...** &rarr; **Project**, lalu import repository **`Xnuvers007/qris-reveng`** (atau klik tombol **Deploy with Vercel** di atas).
3. Pastikan pengaturan proyek berikut sesuai:
   - **Framework Preset:** Otomatis (`Flask` atau `Other`)
   - **Root Directory:** `./`
   - **Build Command & Output Directory:** Kosongkan / gunakan default *(jangan diisi `dist` atau `build`)*
4. Klik **Deploy** dan tunggu proses instalasi `requirements.txt` selesai.

---

## 6. Dokumentasi REST API

Semua endpoint mengembalikan format JSON dengan header CORS terbuka untuk `/api/*`.

### Ringkasan Endpoint
| Method | Endpoint | Deskripsi |
| :--- | :--- | :--- |
| `GET` | `/api/health` | Memeriksa status kesehatan layanan API |
| `GET` | `/api/docs` | Mengembalikan spesifikasi endpoint dalam format JSON |
| `GET` | `/api/analyze` | Menganalisis QRIS via parameter query `?payload=...` atau `?url=...` |
| `POST` | `/api/analyze` | Menganalisis QRIS via upload file (`multipart/form-data`), JSON `url`, atau JSON `payload` |

### Contoh Pemakaian (`curl`)

**1. Upload File Gambar QRIS**
```bash
curl -X POST https://qris-henna.vercel.app/api/analyze \
  -F "file=@qris-toko.png"
```

**2. Analisa dari URL Gambar**
```bash
curl -X POST https://qris-henna.vercel.app/api/analyze \
  -H "Content-Type: application/json" \
  -d '{"url": "https://contoh.com/gambar-qris.jpeg"}'
```

**3. Analisa dari String Payload QRIS (`GET` atau `POST`)**
```bash
curl -X POST https://qris-henna.vercel.app/api/analyze \
  -H "Content-Type: application/json" \
  -d '{"payload": "000201010211...6304B9ED"}'
```

### Contoh Struktur Respons Sukses (`HTTP 200`)
```json
{
  "ok": true,
  "inputSource": "text",
  "decodeMethod": "text",
  "credit": {
    "author": "Xnuvers007",
    "github": "https://github.com/Xnuvers007",
    "notice": "Created by Xnuvers007"
  },
  "result": {
    "ok": true,
    "isQris": true,
    "merchantName": "Chick n booth",
    "merchantCity": "PEKALONGAN",
    "postalCode": "51182",
    "postalInfo": {
      "postalCode": "51182",
      "prefix2": 51,
      "province": "Jawa Tengah",
      "zoneDigit": "5"
    },
    "nmid": "ID1026516352485",
    "criteriaCode": "UMI",
    "mccCode": "5817",
    "crcValid": true,
    "riskLevel": "low",
    "riskStatus": "🟢 VALID (Struktur BI / EMVCo Terverifikasi)"
  }
}
```

### Kode Status Error
- `400 Bad Request` — Input kosong, JSON tidak valid, format gambar rusak, atau URL melanggar aturan keamanan SSRF.
- `413 Payload Too Large` — Ukuran file upload melebihi batas (5 MB gambar / 6 MB request).
- `422 Unprocessable Entity` — Gambar valid, tetapi kode QR gagal terbaca (buram/terpotong).
- `502 Bad Gateway` — Gagal mengunduh gambar dari URL eksternal (timeout atau server tujuan error).

---

## 7. Lapisan Keamanan (Security Hardening)

| Aspek | Implementasi |
| :--- | :--- |
| **Proteksi Anti-SSRF** | Hanya mengizinkan skema `http://` & `https://` pada port standar (`80`/`443`), menolak URL berkredensial, hostname internal (`localhost`, `.local`, `.internal`), obfuscated IP (desimal/hex/oktal), blokir seluruh rentang IP non-global (`127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `::1`, `::ffff:127.0.0.1`), memverifikasi socket `peername` sebelum membaca body (mitigasi DNS rebinding), membatasi redirect maks 3 hop dengan validasi ulang di tiap hop, serta batas stream 5 MB. |
| **Proteksi Upload & Gambar** | File upload hanya diproses di memori (`io.BytesIO`, tidak disimpan ke disk), divalidasi formatnya melalui Pillow (`PNG`, `JPEG`, `WEBP`, `GIF`, `BMP`), dan dibatasi `Image.MAX_IMAGE_PIXELS = 25_000_000` untuk mencegah *decompression bomb*. |
| **Proteksi XSS & CSP** | UI frontend membangun seluruh elemen HTML secara aman menggunakan `document.createTextNode` / `.textContent` tanpa `innerHTML` untuk data untrusted, ditambah **Content Security Policy** ketat tanpa `'unsafe-inline'` pada script & style (`script-src 'self'; style-src 'self'`). |
| **Keamanan Header HTTP** | Mengaktifkan `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, dan `Permissions-Policy` ketat baik di Flask maupun `vercel.json`. |

---

## 8. Batasan Teknis Standar QRIS

> [!NOTE]
> Sesuai spesifikasi resmi **Bank Indonesia & ASPI**, kode QR **QRIS MPM** **tidak pernah menyimpan**:
> - Nomor Induk Kependudukan (NIK / KTP) pemilik rekening,
> - Nomor rekening bank tabungan pribadi, maupun
> - Alamat jalan lengkap *(kecuali bila merchant atau kasir secara opsional mengisi `Tag 62.02` No. HP atau `Tag 62.10` NPWP)*.
>
> Untuk pelaporan tindak penipuan resmi ke penyelenggara (PJSP), perbankan, atau otoritas terkait, data valid terkuat yang diekstrak alat ini adalah **Nama Merchant**, **Kota/Kode Pos**, **NMID (`Tag 51.02`)**, **Kode NNS Penerbit (`93600xxx`)**, **MPAN**, serta **Terminal ID (`Tag 62.07`)**.

---

## 9. Pengujian Otomatis

Menjalankan unit & integration test keamanan + parser:
```bash
python -m unittest tests/test_qris_web.py -v
```
Cakupan pengujian meliputi:
- Endpoint `/api/health`, `/api/docs`, security headers & CSP,
- Decoding payload asli QRIS ShopeePay tanpa *false positive* atau pemotongan digit MPAN,
- Deteksi penyamaran `UMI` & ketidakcocokan Kota vs Kode Pos,
- Deteksi payload hasil tamper CRC16,
- Deteksi **EMVCo CPM (`CPV01`)** + masking PAN dan **Quishing** (`.apk` / domain palsu),
- Pengujian anti-SSRF (blokir `file://`, `ftp://`, `127.0.0.1`, `169.254.169.254`, IPv6 `::1`, DNS resolusi privat `::ffff:127.0.0.1`, port internal `:6379`, dan HTTP 302 redirect ke metadata),
- Penolakan upload non-gambar serta uji end-to-end decoding QR PNG dari upload dan URL HTTPS.

---

## 10. Lisensi

Proyek ini dilisensikan di bawah **MIT License** — lihat berkas [LICENSE](./LICENSE) untuk detail lengkap.  
Hak Cipta &copy; 2026 **[Xnuvers007](https://github.com/Xnuvers007)**.

---

## 11. Daftar Referensi

1. **Bank Indonesia — Quick Response Code Indonesian Standard (QRIS):** [https://www.bi.go.id](https://www.bi.go.id)
2. **ASPI (Asosiasi Sistem Pembayaran Indonesia) — Standar & Pedoman Teknis QRIS MPM/CPM/NNS:** [https://www.aspi-indonesia.or.id](https://www.aspi-indonesia.or.id)
3. **Portal Resmi Informasi QRIS Nasional:** [https://qris.id](https://qris.id)
4. **EMVCo — EMV QR Code Specification for Payment Systems (MPM & CPM):** [https://www.emvco.com](https://www.emvco.com)
5. **OWASP — Server-Side Request Forgery (SSRF) Prevention Cheat Sheet:** [https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html)
6. **Vercel Documentation — Python Serverless Functions Runtime:** [https://vercel.com/docs/functions/runtimes/python](https://vercel.com/docs/functions/runtimes/python)
7. **Flask Web Framework Documentation:** [https://flask.palletsprojects.com](https://flask.palletsprojects.com)
8. **zxing-cpp — C++ / Python Multi-Format 1D/2D Barcode Image Processing Library:** [https://github.com/zxing-cpp/zxing-cpp](https://github.com/zxing-cpp/zxing-cpp)
9. **Pillow (PIL Fork) Documentation:** [https://python-pillow.org](https://python-pillow.org)
10. **HTTPX — Next-Generation HTTP Client for Python:** [https://www.python-httpx.org](https://www.python-httpx.org)
11. **Repository Proyek Resmi (`qris-reveng`):** [https://github.com/Xnuvers007/qris-reveng](https://github.com/Xnuvers007/qris-reveng)
12. **Creator & Maintainer GitHub Profile (Xnuvers007):** [https://github.com/Xnuvers007](https://github.com/Xnuvers007)
