# NetMon Pro

Enterprise network monitoring and IP infrastructure management. Standalone, free tier only.

## How it works
The cloud cannot see a private LAN. So there are three parts:

1. **Probe** (`probe/netmon_probe.py`, Python 3, no packages) runs on one machine inside the network (Windows or Linux, auto-starts). It discovers devices (ping/TCP sweep, ARP, reverse DNS, MAC vendor), checks them, reads SNMP when available, runs diagnostics, sends alerts (Telegram, e-mail) and pushes results out over HTTPS.
2. **Backend** (`supabase/schema.sql`) on a free Supabase project. Schema `netmon`, row level security, roles.
3. **Dashboard** (`web/`, static, Arabic/English) hosted free.

## Rules built in
- A device is OFFLINE only after N consecutive failed checks (default 3).
- A device behind a down parent is "unreachable", not "down", and is kept apart in the logs.
- Outage history is never deleted. Raw per-minute samples are kept 14 days, daily roll-ups are kept.
- No data is simulated. The probe never changes anything on network devices (read-only checks).
- Roles: Super Admin, Network Administrator, IT Support, Viewer. Actions are audit-logged. Passwords are handled by Supabase Auth. Telegram token and SMTP password stay in the probe's local `config.json`.

## Run the probe
1. Open the dashboard, sign in, go to Settings > Probes, create a probe, download `config.json`.
2. On a machine inside the network, put `config.json` next to `netmon_probe.py`, then:
   - Windows (PowerShell as Administrator): `.\install_windows.ps1`
   - Linux: `sudo ./install_linux.sh`

Try without installing: `python3 netmon_probe.py --config config.json --once`.

## Deploy your own
Run `supabase/schema.sql` in a Supabase project, expose the `netmon` schema in the API settings, edit `web/config.js`, deploy `web/` to any static host.

## Tested / not tested
Tested against a real Supabase backend: state machine (single failure is not offline, 3 are, recovery, unreachable vs confirmed), discovery and sync on a real subnet, dashboard flows.
Not tested without a real network: ICMP on every OS, SNMP against real hardware, Telegram and SMTP delivery, Windows installer, multi-VLAN setups.
