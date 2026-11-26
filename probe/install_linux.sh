#!/usr/bin/env bash
# Installs the NetMon probe as a systemd service (auto-start). Run: sudo ./install_linux.sh
set -e
[ "$(id -u)" = 0 ] || { echo "Run with sudo"; exit 1; }
DIR=/opt/netmon-probe
mkdir -p "$DIR"
cp "$(dirname "$0")/netmon_probe.py" "$DIR/"
[ -f "$(dirname "$0")/config.json" ] && cp "$(dirname "$0")/config.json" "$DIR/config.json"
[ -f "$DIR/config.json" ] || { echo "config.json missing (download it from the dashboard: Settings > Probes)"; exit 1; }
chmod 600 "$DIR/config.json"
cat > /etc/systemd/system/netmon-probe.service <<UNIT
[Unit]
Description=NetMon Pro probe
After=network-online.target
Wants=network-online.target
[Service]
ExecStart=$(command -v python3) $DIR/netmon_probe.py --config $DIR/config.json
Restart=always
RestartSec=10
[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable --now netmon-probe
echo "Installed. Logs: journalctl -u netmon-probe -f"
