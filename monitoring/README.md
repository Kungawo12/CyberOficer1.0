# CyberOfficer — Monitoring (Prometheus + Grafana)

Professional, historical dashboards for CyberOfficer using the industry-standard
open-source stack. **Optional and additive** — the security app runs fine without it.

```
CyberOfficer ──/metrics──▶ Prometheus ──PromQL──▶ Grafana
 (your app)      text       scrapes &              draws the
                 numbers    stores history         dashboards
```

## What's here

| File | Role |
|------|------|
| `docker-compose.yml` | Runs Prometheus + Grafana together |
| `prometheus.yml` | Tells Prometheus to scrape CyberOfficer's `/metrics` |
| `grafana/provisioning/datasources/datasource.yml` | Auto-connects Grafana → Prometheus |
| `grafana/provisioning/dashboards/dashboards.yml` | Auto-loads the dashboard |
| `grafana/dashboards/cyberofficer.json` | The "Security Overview" dashboard (8 panels) |

## One-time setup

1. **Install the metrics library** so the app's `/metrics` page returns real data:
   ```bash
   pip install prometheus-client
   ```
   (Already added to `requirements.txt`. Without it, `/metrics` returns a friendly note instead of metrics.)

2. **Run CyberOfficer** as usual so `/metrics` is live:
   ```bash
   python main.py
   ```
   The app serves on `https://localhost:8443` (or `http://localhost:8080` if no certs).
   Verify the endpoint:
   ```bash
   curl -k https://localhost:8443/metrics    # or http://localhost:8080/metrics
   ```

3. **Start the monitoring stack** (needs Docker Desktop):
   ```bash
   cd monitoring
   docker compose up -d
   ```

## Open it

| Tool | URL | Login |
|------|-----|-------|
| **Grafana** (your dashboards) | http://localhost:3000 | `admin` / `cyberofficer` |
| **Prometheus** (raw queries) | http://localhost:9090 | — |

In Grafana, open the **"CyberOfficer — Security Overview"** dashboard (auto-loaded).
It refreshes every 10s. Data accumulates over time — the trend panels fill in as scans run.

## Notes

- **Scrape target:** `prometheus.yml` defaults to `host.docker.internal:8443` over HTTPS
  (self-signed cert → verification skipped). If you run the app on HTTP `:8080`, edit
  `prometheus.yml` to use `scheme: http` and target `host.docker.internal:8080`
  (the alternative is commented in the file).
- **Privacy:** the metrics contain **no personal data** — only counts and low-cardinality
  labels (`severity`, OSI `layer`). No emails, IPs, or file names ever enter Prometheus.
- **Stop / remove:**
  ```bash
  docker compose down          # stop
  docker compose down -v       # stop + delete stored metrics history
  ```
- **Check Prometheus is scraping:** open http://localhost:9090/targets — the
  `cyberofficer` target should be **UP**. If it's DOWN, the app isn't running or the
  scheme/port in `prometheus.yml` doesn't match how the app is served.
