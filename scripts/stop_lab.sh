#!/usr/bin/env bash
# Tắt nginx và bind9 của lab. Không đụng tới Suricata (dùng run_live.sh stop)
# và không bật lại service mặc định.
#   scripts/stop_lab.sh                         # tắt cả hai unit
#   scripts/stop_lab.sh ids-lab-nginx.service   # chỉ tắt unit được nêu (main.py dùng cách này)
set -euo pipefail

all_units=(ids-lab-nginx.service ids-lab-bind9.service)

for arg in "$@"; do
    case $arg in
        ids-lab-nginx.service|ids-lab-bind9.service) ;;
        *) echo "[ERROR] Unknown unit: $arg (allowed: ${all_units[*]})" >&2; exit 2 ;;
    esac
done

if (( EUID != 0 )); then
    exec sudo -- "$0" "$@"
fi

if (( $# > 0 )); then
    units=("$@")
else
    units=("${all_units[@]}")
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

echo "[SUCCESS] Stopped: ${units[*]}"
