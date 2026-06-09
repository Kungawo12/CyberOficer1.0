"""
Prometheus metrics exporter — exposes CyberOfficer's live state as time-series
metrics so Prometheus can scrape them and Grafana can render professional dashboards.

Design: a CUSTOM COLLECTOR reads `state.app_state` at SCRAPE TIME, so every metric
always reflects the current truth — we never have to instrument each code path; the
shared state (the single source of truth) is mirrored straight to Prometheus.

Optional dependency: the whole module degrades gracefully if `prometheus_client`
isn't installed (the /metrics endpoint then returns a friendly note instead of 500).
"""
try:
    from prometheus_client import CollectorRegistry, generate_latest, CONTENT_TYPE_LATEST
    from prometheus_client.core import GaugeMetricFamily, CounterMetricFamily
    _AVAILABLE = True
except Exception:
    _AVAILABLE = False
    CONTENT_TYPE_LATEST = "text/plain"

import state

# OSI/posture grade → numeric so Grafana can graph it (higher = healthier).
_GRADE_VAL = {"WEAK": 0, "OK": 1, "STRONG": 2}
_SEVERITIES = ("critical", "high", "medium", "low")


def available() -> bool:
    return _AVAILABLE


class CyberOfficerCollector:
    """Yields the current security posture as Prometheus metrics on every scrape."""

    def collect(self):
        s     = state.app_state
        stats = s.get("stats", {})

        # ── Cumulative counters (lifetime totals) ──────────────────────────────
        for name, doc, val in [
            ("cyberofficer_threats_found_total",    "Total threats ever detected",        stats.get("threats_found", 0)),
            ("cyberofficer_threats_resolved_total", "Total threats resolved by the user",  stats.get("threats_resolved", 0)),
            ("cyberofficer_emails_scanned_total",   "Total emails scanned",                stats.get("emails_scanned", 0)),
            ("cyberofficer_files_scanned_total",    "Total files scanned",                 stats.get("files_scanned", 0)),
        ]:
            c = CounterMetricFamily(name, doc)
            c.add_metric([], float(val))
            yield c

        # ── Open threats (current gauge) ───────────────────────────────────────
        g = GaugeMetricFamily("cyberofficer_open_threats", "Currently open (unresolved) threats")
        g.add_metric([], float(s.get("threat_count", 0)))
        yield g

        # Open threats broken down by severity — powers a stacked Grafana panel.
        by_sev = {k: 0 for k in _SEVERITIES}
        for t in s.get("threats", []):
            if t.get("status") == "open":
                sev = t.get("severity", "low")
                by_sev[sev] = by_sev.get(sev, 0) + 1
        sev_g = GaugeMetricFamily("cyberofficer_open_threats_by_severity",
                                  "Open threats by severity", labels=["severity"])
        for sev in _SEVERITIES:
            sev_g.add_metric([sev], float(by_sev.get(sev, 0)))
        yield sev_g

        # ── Protection state (0/1 gauges) ──────────────────────────────────────
        for name, doc, on in [
            ("cyberofficer_vpn_active",    "VPN (Cloudflare WARP) connected (1=yes)", s.get("vpn_active")),
            ("cyberofficer_shield_active", "Shield content/threat filter on (1=yes)", s.get("shield_active")),
            ("cyberofficer_scanning",      "A scan is currently running (1=yes)",     s.get("scanning")),
        ]:
            gg = GaugeMetricFamily(name, doc)
            gg.add_metric([], 1.0 if on else 0.0)
            yield gg

        # ── OSI posture ────────────────────────────────────────────────────────
        osi = s.get("osi") or {}
        if osi:
            og = GaugeMetricFamily("cyberofficer_osi_score", "OSI overall posture score (0-100)")
            og.add_metric([], float(osi.get("score") or 0))
            yield og

            layer_g = GaugeMetricFamily(
                "cyberofficer_osi_layer_grade",
                "Per-layer health (0=weak, 1=ok, 2=strong)", labels=["layer", "name"])
            report = osi.get("report") or {}
            for l in report.get("layers", []):
                if l.get("checked"):
                    layer_g.add_metric([str(l.get("number")), str(l.get("name", ""))],
                                       float(_GRADE_VAL.get(l.get("grade"), -1)))
            yield layer_g

        # ── Digital footprint ──────────────────────────────────────────────────
        fp = s.get("footprint") or {}
        for name, doc, key in [
            ("cyberofficer_brokers_found",   "Data brokers likely holding the user's data", "brokers_found"),
            ("cyberofficer_brokers_confirmed", "Brokers with CONFIRMED exposure",          "confirmed_count"),
            ("cyberofficer_breach_count",    "Known breaches the user's email appears in",  "breach_count"),
            ("cyberofficer_opt_outs_sent",   "Opt-out removal requests drafted/sent",       "opt_outs_sent"),
        ]:
            fg = GaugeMetricFamily(name, doc)
            fg.add_metric([], float(fp.get(key, 0) or 0))
            yield fg


def render():
    """Return (payload_bytes, content_type) for the /metrics endpoint."""
    if not _AVAILABLE:
        return (b"# prometheus_client not installed. Run: pip install prometheus-client\n",
                CONTENT_TYPE_LATEST)
    reg = CollectorRegistry()
    reg.register(CyberOfficerCollector())
    return generate_latest(reg), CONTENT_TYPE_LATEST
