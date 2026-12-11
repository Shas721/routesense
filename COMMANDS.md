# RouteSense AI — Quick-Start & Demo Commands

Follow these steps in order every time you start the project.

---

## Optional: Reset Old Topology Hosts (when changing device count, e.g. 30 → 4)
Clears old hosts/events while keeping your Active/Dry-Run mitigation setting:
```bash
sqlite3 ~/routesense/ryu_controller/routesense.db "DELETE FROM topology_hosts; DELETE FROM topology_switches; DELETE FROM detection_events; DELETE FROM blocked_flows; DELETE FROM mitigation_actions;"
```

---

## Step 1 — Start the Backend (Ubuntu Terminal 1)
```bash
cd ~/routesense/backend
source .venv/bin/activate
python -m uvicorn main:app --host 0.0.0.0 --port 8000
```
Wait until you see Uvicorn running on port `8000`.

---

## Step 2 — Start the Ryu Controller (Ubuntu Terminal 2)
```bash
sudo mn -c
pkill -f ryu-manager || true
cd ~/routesense
source ~/routesense-env/bin/activate
ryu-manager --ofp-listen-host 0.0.0.0 --ofp-tcp-listen-port 6653 ryu_controller/routesense_controller.py
```
Wait for the message:
`RouteSense: Ready for OpenFlow switch connections`

---

## Step 3 — Start Mininet (Ubuntu Terminal 3)

- **2 devices:**
  ```bash
  sudo mn --topo single,2 --controller remote,ip=127.0.0.1,port=6653 --switch ovsk,protocols=OpenFlow13
  ```
- **4 devices:**
  ```bash
  sudo mn --topo single,4 --controller remote,ip=127.0.0.1,port=6653 --switch ovsk,protocols=OpenFlow13
  ```
- **5 devices:**
  ```bash
  sudo mn --topo single,5 --controller remote,ip=127.0.0.1,port=6653 --switch ovsk,protocols=OpenFlow13
  ```
- **30 devices:**
  ```bash
  sudo mn --topo single,30 --controller remote,ip=127.0.0.1,port=6653 --switch ovsk,protocols=OpenFlow13
  ```

Wait for `mininet>` and test connectivity:
```text
mininet> pingall
```
Expected: `Results: 0% dropped`

---

## Step 4 — Start the Frontend (Ubuntu Terminal 4)
```bash
cd ~/routesense/frontend
npm run dev -- --host 0.0.0.0 --port 5174
```

---

## Step 5 — Connect Your Mac to Ubuntu (SSH Port Forwarding)

**Mac Terminal 1 (Frontend):**
```bash
ssh -L 5174:127.0.0.1:5174 shashank@192.168.64.2
```

**Mac Terminal 2 (Backend):**
```bash
ssh -L 8000:127.0.0.1:8000 shashank@192.168.64.2
```

Now open **`http://localhost:5174`** on your Mac browser.

---

## Step 6 — Enable Active Blocking or Dry-Run Mode (Optional)

**Enable Active Blocking (`dry_run = false`):**
```bash
curl -s -X POST http://127.0.0.1:8000/api/mitigation/config -H "Content-Type: application/json" -d '{"mitigation_enabled": true, "dry_run": false}'
```

**Switch back to Dry-Run (`dry_run = true`):**
```bash
curl -s -X POST http://127.0.0.1:8000/api/mitigation/config -H "Content-Type: application/json" -d '{"mitigation_enabled": true, "dry_run": true}'
```

---

## Step 7 — Attack Commands (Inside `mininet>`)

### Single-host attacks (run ~15–22s until `[BLOCKED]`, then `Ctrl + C`)
- **`DoS GoldenEye` (`h1` → `h2`, port 80):**
  ```text
  mininet> h1 hping3 --udp -k -s 5555 -p 80 -d 458 -i u200000 10.0.0.2
  ```
- **`SSH-Patator` (`h3` → `h2`, port 22):**
  ```text
  mininet> h3 hping3 --udp -k -s 5556 -p 22 -d 38 -i u26667 10.0.0.2
  ```
- **`DoS Hulk` (`h3` → `h2`, port 80):**
  ```text
  mininet> h3 hping3 --udp -k -s 5558 -p 80 -d 1418 -i u200000 10.0.0.2
  ```

### Simultaneous attacks from multiple devices (`h1`, `h3`, `h4`)
```text
mininet> h1 hping3 --udp -k -s 5551 -p 80 -d 458 -i u200000 10.0.0.2 &
mininet> h3 hping3 --udp -k -s 5553 -p 80 -d 458 -i u200000 10.0.0.2 &
mininet> h4 hping3 --udp -k -s 5554 -p 22 -d 38 -i u26667 10.0.0.2 &
```
Stop all background attacks:
```text
mininet> sh sudo pkill hping3
```

### Verify unaffected hosts still pass traffic
```text
mininet> h1 ping -c 3 h4
mininet> h3 ping -c 3 h4
```

---

## Step 8 — Unblock & Recover Host Back to Normal (Green `CONNECTED`)

1. Stop any running attack (`Ctrl + C` or `mininet> sh sudo pkill hping3`).
2. Wait **60s** for automatic expiry, **or** click the host in the topology → **Unblock**, **or** run:
   ```bash
   curl -s -X POST http://127.0.0.1:8000/api/mitigation/unblock/1
   ```
3. When the host shows **`VERIFYING RECOVERY`**, send normal traffic in `mininet>`:
   ```text
   mininet> h1 ping -c 5 h2
   ```

---

## Step 9 — Inspect Open vSwitch & SQLite Database (Ubuntu)
```bash
sudo ovs-vsctl show
sudo ovs-ofctl -O OpenFlow13 dump-flows s1
sudo ovs-ofctl -O OpenFlow13 dump-flows s1 | grep "actions=drop"
```
```bash
sqlite3 -header -column ~/routesense/ryu_controller/routesense.db "SELECT id, flow_key, attack_type, mode, status, expires_at FROM blocked_flows ORDER BY id DESC LIMIT 10;"
sqlite3 -header -column ~/routesense/ryu_controller/routesense.db "SELECT id, timestamp, flow_key, attack_type, result, action FROM mitigation_actions ORDER BY id DESC LIMIT 10;"
```

---

## Step 10 — Run Automated Tests & Sync Git

**Run tests:**
```bash
cd ~/routesense
./backend/.venv/bin/pytest ryu_controller/tests/ backend/tests/test_mitigation_api.py ml/tests/test_feature_schema.py ml/tests/test_isolation_forest.py -v
cd frontend && npm run lint && npm run build
```

**Sync Mac → Ubuntu:**
```bash
# On Mac:
cd /Users/shashankj/Desktop/gitrep/routesense
git add . && git commit -m "Update RouteSense AI" && git push origin main

# On Ubuntu:
cd ~/routesense && git pull origin main
```
