# QRIS Forensic Inspector (Python + Vercel)

Created by [Xnuvers007](https://github.com/Xnuvers007)

Web app & REST API berbasis Python (Flask) untuk membongkar isi asli QRIS (Reverse Engineer) sesuai spesifikasi **EMVCo MPM/CPM** dan **Bank Indonesia / ASPI**.

## Fitur Utama
- **3 Mode Input:** Upload/Drag-and-Drop/Paste `Ctrl+V` file gambar (`PNG`, `JPEG`, `WEBP`, `GIF`, `BMP`), **URL gambar langsung**, atau paste **string payload QRIS** (`000201...` / Base64 CPM / URL).
- **Bedah Lengkap EMVCo & BI QRIS:** Nama Merchant (`59`), Nama/Kota Lokal (`64`), Kota & Provinsi Kode Pos Indonesia (`60`, `61`), NMID PTEN (`51.02`), Skala Usaha (`UMI`/`UKE`/`UME`/`UBE`/`PSO`/`BLU`/`DON`), Kategori MCC (`52`), PJSP NNS `93600xxx` & Source of Fund (`26–51`), Tag Tambahan (`62`), Ekstensi (`80–99`), serta validasi **CRC16-CCITT (`Tag 63`)**.
- **Anti-Fraud Cerdas:** Deteksi penyamaran `UMI` atas nama bank/instansi, ketidaksesuaian kota vs zona kode pos, QR Mode Pembeli (`EMVCo CPM`), serta analisis risiko *Quishing* (tautan `.apk`, shortlink, domain palsu).
- **Keamanan:** Proteksi anti-SSRF pada URL gambar (blokir IP privat/loopback/metadata/redirect jahat/DNS rebinding), batas file 5 MB + limit pixel bomb, XSS-safe DOM rendering, dan header CSP ketat tanpa inline script.

## Struktur Folder
```text
untukvercel/
├── api/
│   ├── index.py          # Entrypoint Flask (API + fallback static lokal)
│   └── qris_engine.py    # Parser QRIS EMVCo/BI, image decoder, & SSRF guard
├── public/
│   ├── index.html        # UI Web (dilayani langsung via Edge CDN di Vercel)
│   ├── styles.css
│   ├── app.js
│   └── favicon.svg
├── tests/
│   └── test_qris_web.py   # Pengujian parser, API, XSS, dan keamanan SSRF
├── requirements.txt
├── vercel.json
└── README.md
```

## Jalankan di Lokal
```bash
pip install -r requirements.txt
python api/index.py
```
Buka `http://127.0.0.1:5000`.

## Endpoint API
- `GET /api/health` &mdash; Cek status layanan
- `GET /api/docs` &mdash; Spesifikasi endpoint JSON
- `POST /api/analyze` &mdash; Terima `multipart/form-data` (`file`), atau JSON (`{"url": "..."}` / `{"payload": "..."}`)
- `GET /api/analyze?payload=...` atau `GET /api/analyze?url=...`
