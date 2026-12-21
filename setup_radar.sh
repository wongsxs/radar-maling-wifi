#!/usr/bin/env bash
set -e

echo "=================================================="
echo "  📡 POWERED BY YuuDev • RADAR WI-FI PORT 8090    "
echo "  📘 FB : Tri Wahyudi                             "
echo "=================================================="
echo ""
if [ ! -f .env ] && [ -f .env.example ]; then
  cp .env.example .env
  echo "[INFO] .env dibuat dari .env.example (isi token Telegram kalau mau notif otomatis)."
fi
echo "Menjalankan Radar Penyusup Wi-Fi..."
python3 radar_wifi.py
