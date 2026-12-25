# Isolated Suricata IDS Testbed Lab

Minimal, reproducible Docker testbed for network intrusion detection evaluation (**Analýza a detekce síťových útoků pomocí IDS/IPS systémů**) and automated SecOps QA testing.

## Architecture

```text
+-------------------------------------------------------------------+
|  Docker Internal Bridge Network: ids_net (internal: true)         |
|                                                                   |
|  +---------------+   HTTP :8080   +----------------------------+  |
|  |  traffic-gen  | -------------> |  target (Flask :8080)      |  |
|  |  (pytest,     |                |  +  suricata (IDS mode)    |  |
|  |   scripts)    |                |  network_mode:             |  |
|  +-------+-------+                |    service:target          |  |
|          |                        +-------------+--------------+  |
|          | (ro) ./logs                          | (rw) ./logs     |
|          +------------------ eve.json <---------+                 |
+-------------------------------------------------------------------+
```

### Custom Suricata Rules (`suricata/rules/local.rules`)

| SID | Category | Pattern Detected |
|---|---|---|
| `1000001` | SQL Injection | `UNION SELECT` or `' OR 1=1` in HTTP URI |
| `1000002` | XSS | `<script>` in HTTP URI |
| `1000003` | Path Traversal | `../` or `/etc/passwd` in raw HTTP URI |
| `1000004` | Scanner User-Agent | `sqlmap` or `Nikto` in `User-Agent` header |

## Quick Start

1. **Build and start the lab:**
   ```bash
   docker compose build
   docker compose up -d
   ```

2. **Run automated QA detection tests (True Positives & False Positives):**
   ```bash
   docker compose exec traffic-gen pytest -v tests/test_ids_detection.py
   ```

3. **Run demo mixed traffic & generate thesis charts:**
   ```bash
   docker compose exec traffic-gen python scripts/run_demo_traffic.py
   docker compose exec traffic-gen python scripts/analyze_logs.py
   ```
   Generated outputs in `./reports/`:
   - `alerts_by_signature.png`
   - `alerts_timeline.png`
   - `ground_truth.json`

4. **Tear down and clean up:**
   ```bash
   docker compose down -v
   ```

## Troubleshooting

- **Permission issues reading `logs/eve.json` on Linux:**
  Suricata runs inside the container and creates `logs/eve.json` owned by `root` (or the container's `suricata` UID). If your host user cannot read it directly, run:
  ```bash
  sudo chmod 644 logs/eve.json
  ```
- **Verify which interface Suricata is sniffing:**
  Check the startup log to confirm Suricata bound to the shared interface (`eth0` or equivalent):
  ```bash
  docker compose logs suricata
  ```
- **Verify Suricata rule syntax directly:**
  ```bash
  docker compose exec suricata suricata -T -c /etc/suricata/suricata.yaml
  ```
  ![Alerts by Signature](reports/alerts_by_signature.png) и ![Alerts Timeline](reports/alerts_timeline.png)
