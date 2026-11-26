"""Drives the probe's real state machine with scripted check results and pushes to the real backend.
Verifies: no offline on a single failure, confirmation after N fails, outage logging, recovery, unreachable-vs-down for children."""
import sys, os, json, time
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "probe"))
import netmon_probe as n
cfgp = sys.argv[1]
p = n.Probe(cfgp)
p.sync()
p.settings["monitoring"].update({"confirm_fails": 3, "retries": 1})
p.baseline_done = True
import uuid
def mk(ip, parent=None):
    d = {"id": str(uuid.uuid4()), "ip": ip, "mac": None, "status": "unknown", "fails": 0, "pushed": False, "dtype": "unknown",
         "first_seen": n.now_iso(), "is_new": True, "monitored": True, "critical": False, "parent_id": parent}
    p.devices[d["id"]] = d; return d
sw = mk("10.99.0.1"); pc = mk("10.99.0.2", sw["id"]); lone = mk("10.99.0.3")
script = {}
def fake(d):
    seq = script.get(d["ip"], [])
    r = seq.pop(0) if seq else (True, 0.0, 1.2)
    return {"ok": r[0], "loss": 0.0 if r[0] else 100.0, "rtt": r[2] if r[0] else None, "rtt_max": r[2], "method": "fake"}
p.check_device = fake
F = (False, 100.0, None)
# lone: 1 failure then ok (must stay online), later 3 failures (offline) then recover
script["10.99.0.3"] = [(True,0,1)] + [F] + [(True,0,1)] + [F, F, F, F] + [(True,0,1)]
# switch fails 3 times (offline), pc fails 3 times at same time (unreachable), then switch recovers while pc still failing 
script["10.99.0.1"] = [(True,0,1)]*2 + [F, F, F] + [(True,0,1)]*3
script["10.99.0.2"] = [(True,0,1)]*2 + [F, F, F, F, F] + [(True,0,1)]*1
log = []
for i in range(8):
    p.monitor_cycle()
    log.append((i, {d["ip"]: d["status"] for d in p.devices.values()}))
    time.sleep(0.2)
for i, s in log: print(i, s)
for k, b in list(p.buckets.items()): p.flush_bucket(k, b)
p.sync()
print("outages queued after sync:", len(p.pending["outages"]))
print(json.dumps([{"ip": o["ip"], "kind": o["kind"], "ended": bool(o.get("ended_at"))} for o in p.pending["outages"].values()]))
print("alerts:", [(a["kind"], a["title"]) for a in p.pending["alerts"]] )
