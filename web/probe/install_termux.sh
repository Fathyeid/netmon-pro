#!/data/data/com.termux/files/usr/bin/bash
# usage (inside Termux): curl -fsSL https://netmon-pro.vercel.app/probe/install_termux.sh | bash -s -- PROBE_KEY
KEY="$1"
[ -n "$KEY" ] || { echo "Missing probe key"; exit 1; }
echo "[1/3] Installing Python..."
pkg install -y python curl || { echo "pkg failed. Open Termux, run: termux-change-repo, pick any mirror, then paste the command again."; exit 1; }
DIR="$HOME/netmon"
mkdir -p "$DIR"
echo "[2/3] Downloading scanner..."
curl -fsSL https://netmon-pro.vercel.app/probe/netmon_probe.py -o "$DIR/netmon_probe.py"
cat > "$DIR/config.json" <<CFG
{"supabase_url":"https://umksjkamcwkazkcmqlll.supabase.co","supabase_anon_key":"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6InVta3Nqa2FtY3drYXprY21xbGxsIiwicm9sZSI6ImFub24iLCJpYXQiOjE3OTU2MTQ1MDAsImV4cCI6MjExMTE5MDUwMH0.KyMS0Mh5axh-_z-KV7Cf-ZQXO1Ed14y1KGkt9cljhnM","probe_key":"$KEY","workers":48}
CFG
chmod 600 "$DIR/config.json"
cat > "$DIR/start.sh" <<ST
#!/data/data/com.termux/files/usr/bin/bash
termux-wake-lock 2>/dev/null
pkill -f netmon_probe.py 2>/dev/null
nohup python $DIR/netmon_probe.py --config $DIR/config.json > $DIR/probe.log 2>&1 &
ST
chmod +x "$DIR/start.sh"
grep -q netmon/start.sh "$HOME/.bashrc" 2>/dev/null || echo 'pgrep -f netmon_probe.py >/dev/null || bash ~/netmon/start.sh' >> "$HOME/.bashrc"
echo "[3/3] Starting..."
bash "$DIR/start.sh"
sleep 3
echo "Done. Scanner is running. Open the dashboard IP map page. Keep Termux open and the phone on the network Wi-Fi."
