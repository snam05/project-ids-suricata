#!/usr/bin/env bash
# Tắt nginx và bind9 của lab. Không đụng tới Suricata (dùng run_live.sh stop)
# và không bật lại service mặc định.
set -euo pipefail

units=(ids-lab-nginx.service ids-lab-bind9.service)

if (( EUID != 0 )); then
    exec sudo -- "$0" "$@"
fi

for unit in "${units[@]}"; do
    if systemctl is-active --quiet "$unit"; then
        echo "[INFO] Stopping $unit..."
        systemctl stop "$unit"
    else
        echo "[OK] $unit is already stopped."
    fi
    systemctl reset-failed "$unit" 2>/dev/null || true
done

echo "[SUCCESS] Lab nginx and bind9 are stopped."
