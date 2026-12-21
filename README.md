# 📡 YuuDev Wi-Fi Radar — Pendeteksi Penyusup Wi-Fi + Notif Telegram

Pantau siapa saja yang nyambung ke Wi-Fi rumah/kosan secara real-time, deteksi HP asing yang nebeng diam-diam, dan kirim notifikasi otomatis ke Telegram:
- **Zero library ribet:** 100% Python 3 bawaan (`python radar_wifi.py`), jalan di **Windows, Linux, macOS, dan Termux**.
- **Web Radar Panel:** tampilan dark security radar animasi + tabel IP, MAC Address, deteksi vendor perangkat (`Samsung`, `Xiaomi`, `Apple`, `TP-Link`, `ESP32`), tombol **`Tandai Dikenal`**, dan log live.
- **Notif Bot Telegram:** otomatis kirim detail IP, MAC, dan Vendor begitu ada perangkat baru yang belum ada di whitelist (`known_devices.json`).

## 🚀 Cara Pakai (Cepat & Gratis)

### 1. Clone Repo
```bash
git clone https://github.com/wongsxs/radar-maling-wifi.git
cd radar-maling-wifi
```

### 2. Pasang Notif Telegram (Opsional)
Salin `.env.example` menjadi `.env`, lalu isi `TELEGRAM_BOT_TOKEN` (dari `@BotFather`) dan `TELEGRAM_CHAT_ID` (dari `@userinfobot`):
```bash
cp .env.example .env
```

### 3. Jalankan Radar Wi-Fi
```bash
python radar_wifi.py
```
*(Di Linux/Termux pakai `python3 radar_wifi.py`)*

Buka panel web di browser:
`http://localhost:8090`

Klik **`✅ Tandai Semua Dikenal`** saat pertama kali scan supaya semua HP/laptop keluargamu masuk whitelist. Jika nanti ada perangkat asing baru konek ke Wi-Fi, radar otomatis menandai **`🚨 ASING!`** dan mengirim notif ke Telegram!
