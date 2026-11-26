#!/usr/bin/env bash
# usage: curl -fsSL https://netmon-pro.vercel.app/probe/install.sh | sudo bash -s -- PROBE_KEY
set -e
KEY="$1"
[ -n "$KEY" ] || { echo "Missing probe key"; exit 1; }
[ "$(id -u)" = 0 ] || { echo "Run with sudo"; exit 1; }
command -v python3 >/dev/null 2>&1 || { apt-get update && apt-get install -y python3; } || yum install -y python3
DIR=/opt/netmon-probe
mkdir -p "$DIR"
curl -fsSL https://netmon-pro.vercel.app/probe/netmon_probe.py -o "$DIR/netmon_probe.py"
cat > "$DIR/config.json" <<CFG
{"supabase_url":"https://umksjkamcwkazkcmqlll.supabase.co","supabase_anon_key":"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6InVta3Nqa2FtY3drYXprY21xbGxsIiwicm9sZSI6ImFub24iLCJpYXQiOjE3OTU2MTQ1MDAsImV4cCI6MjExMTE5MDUwMH0.KyMS0Mh5axh-_z-KV7Cf-ZQXO1Ed14y1KGkt9cljhnM","probe_key":"$KEY"}
CFG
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
echo "Done. NetMon probe is installed and running."
