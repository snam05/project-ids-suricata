#!/usr/bin/env bash
# Bật nginx và bind9 bằng config trong repo (không dùng config mặc định của
# /etc/nginx và /etc/bind). Suricata chạy riêng bằng run_offline.sh / run_live.sh.
set -euo pipefail

repo_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
nginx_conf="$repo_dir/config/nginx.conf"
bind_src="$repo_dir/config/bind"
bind_dir=/etc/bind/ids-lab
nginx_unit=ids-lab-nginx.service
bind_unit=ids-lab-bind9.service

if (( EUID != 0 )); then
    exec sudo -- "$0" "$@"
fi

for pkg in nginx bind9; do
    if ! dpkg-query -W -f='${db:Status-Status}' "$pkg" 2>/dev/null | grep -qx installed; then
        echo "[ERROR] $pkg is not installed. Aborting."
        exit 1
    fi
done
echo "[INFO] All required packages are installed."

# Kiểm tra config trước khi chạy.
install -d -m 0755 "$bind_dir"
install -m 0644 "$bind_src/named.conf" "$bind_src/db.ids.test" "$bind_dir/"
nginx -t -c "$nginx_conf"
named-checkconf "$bind_dir/named.conf"
named-checkzone ids.test "$bind_dir/db.ids.test" >/dev/null
echo "[INFO] Project configs are valid."

# Service mặc định chiếm cổng 80/53 thì phải tắt để dùng config của dự án.
for svc in nginx bind9; do
    if systemctl is-active --quiet "$svc"; then
        echo "[INFO] Stopping default $svc service (conflicts with lab config)..."
        systemctl stop "$svc"
    fi
done

start_unit() {
    local unit=$1
    shift
    if systemctl is-active --quiet "$unit"; then
        echo "[OK] $unit is already running."
        return
    fi
    systemctl reset-failed "$unit" 2>/dev/null || true
    echo "[INFO] Starting $unit..."
    systemd-run --quiet --unit="$unit" --property=Type=exec \
        --property=Restart=no --property=RuntimeDirectory=named \
        --property=RuntimeDirectoryPreserve=yes -- "$@"
    sleep 0.5
    systemctl is-active --quiet "$unit" || {
        echo "[ERROR] $unit failed. See: journalctl -u $unit -b"
        exit 1
    }
}

mkdir -p /var/log/nginx
start_unit "$nginx_unit" "$(command -v nginx)" -c "$nginx_conf" -g 'daemon off;'
start_unit "$bind_unit" "$(command -v named)" -f -u bind -c "$bind_dir/named.conf"

echo "[SUCCESS] Lab nginx and bind9 are running with project config."
