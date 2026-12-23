# Deploy ke Vercel

Satu repo, dua proyek Vercel: API (`fastapi-attack-detection`) dan dashboard (`cyber-attack-dashboard`).

## 0. Siapkan dua kunci (jangan di-commit)

```powershell
# APP_KEY (jalankan di folder cyber-attack-dashboard)
php artisan key:generate --show
# WEBHOOK_TOKEN
python -c "import secrets; print(secrets.token_hex(32))"
```

## 1. Proyek API

1. vercel.com > **Add New > Project** > import repo ini.
2. **Root Directory**: `fastapi-attack-detection`.
3. Environment Variables: `WEBHOOK_TOKEN`.
4. Deploy, lalu catat domain produksinya. Buka `/`; harus tampil `"model_loaded": true`.

## 2. Database

1. Di Vercel: **Storage > Create Database > Neon (Postgres)**.
2. Buka **SQL Editor** di Neon, jalankan isi `cyber-attack-dashboard/database/neon-schema.sql`.
3. Salin connection string (`postgresql://...`).

## 3. Proyek dashboard

1. Import repo yang sama sekali lagi sebagai proyek baru.
2. **Root Directory**: `cyber-attack-dashboard`. **Framework Preset**: Container.
3. Environment Variables:

| Nama | Isi |
|---|---|
| `APP_KEY` | hasil langkah 0 (diawali `base64:`) |
| `DB_URL` | connection string Neon |
| `FASTAPI_URL` | `https://<domain-api>` |
| `WEBHOOK_TOKEN` | sama persis dengan di API |
| `APP_URL` | `https://<domain-dashboard>` |

4. Deploy.

## 4. Sambungkan API ke dashboard

Di proyek API tambahkan `LARAVEL_WEBHOOK_URL` = `https://<domain-dashboard>/webhook/live-traffic`, lalu **Redeploy**.

## 5. Live sniffer (tetap di komputer lokal)

Vercel tidak bisa menangkap paket jaringan. Jalankan di komputer Anda (Windows: butuh Npcap dan terminal Administrator):

```powershell
cd fastapi-attack-detection
$env:FASTAPI_WEBHOOK_URL = "https://<domain-api>/predict/live"
$env:WEBHOOK_TOKEN = "<token>"
python sniffer.py
```

## Catatan

- Gunakan domain **produksi**. URL preview biasanya dilindungi login Vercel.
- Akses pertama setelah lama diam bisa lambat (cold start). Jika badge tertulis "Offline", muat ulang.
- Container runtime Vercel masih berstatus Beta.
- Simulator di dashboard terbuka untuk semua pengunjung.
