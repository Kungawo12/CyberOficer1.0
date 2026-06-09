"""
Cloud metrics push — sends CyberOfficer's metrics to Grafana Cloud via OpenTelemetry
(OTLP). This is the NO-DOCKER path: Grafana Cloud hosts both Prometheus and Grafana,
so nothing runs locally. The app PUSHES its numbers out on a timer instead of being
scraped.

Privacy: only counts + low-cardinality labels (severity, layer) leave the machine —
never emails, IPs, or file names (same rule as the local exporter).

Config (set in .env — copy these from the Grafana Cloud "OpenTelemetry / OTLP" page):
    OTEL_EXPORTER_OTLP_ENDPOINT   e.g. https://otlp-gateway-...grafana.net/otlp
    OTEL_EXPORTER_OTLP_PROTOCOL   http/protobuf
    OTEL_EXPORTER_OTLP_HEADERS    Authorization=Basic <base64(instanceID:token)>

Gated on OTEL_EXPORTER_OTLP_ENDPOINT — if it's not set, this does nothing (the app
runs exactly as before). So it's safe to leave wired in even when not using the cloud.
"""
import os

_SEVERITIES = ("critical", "high", "medium", "low")
_GRADE_VAL = {"WEAK": 0, "OK": 1, "STRONG": 2}


def _set_status(enabled: bool, status: str, endpoint: str = ""):
    """Record cloud-metrics health in shared state so the dashboard can show it."""
    try:
        import state
        state.app_state["cloud_metrics"] = {"enabled": enabled, "status": status, "endpoint": endpoint}
    except Exception:
        pass
    return status


def start_cloud_metrics():
    """
    Start pushing metrics to Grafana Cloud, if configured. Returns a short status
    string for logging and records health in state. Safe to call unconditionally.
    """
    endpoint = os.getenv("OTEL_EXPORTER_OTLP_ENDPOINT", "").strip()
    if not endpoint:
        return _set_status(False, "cloud metrics off (set OTEL_EXPORTER_OTLP_ENDPOINT in .env to enable)")

    try:
        from opentelemetry import metrics
        from opentelemetry.metrics import Observation
        from opentelemetry.sdk.metrics import MeterProvider
        from opentelemetry.sdk.metrics.export import PeriodicExportingMetricReader
        from opentelemetry.exporter.otlp.proto.http.metric_exporter import OTLPMetricExporter
        from opentelemetry.sdk.resources import Resource
    except Exception:
        return _set_status(False, "cloud metrics: OpenTelemetry not installed — run "
                           "`pip install opentelemetry-sdk opentelemetry-exporter-otlp-proto-http`", endpoint)

    import state
    import logging
    # Failed pushes to Grafana Cloud (offline / DNS hiccup) must NOT flood the terminal
    # with tracebacks — they're transient and harmless. Silence the OTLP exporter's logs.
    for _name in ("opentelemetry.exporter.otlp.proto.http.metric_exporter",
                  "opentelemetry.sdk.metrics._internal.export",
                  "opentelemetry.sdk.metrics.export"):
        logging.getLogger(_name).setLevel(logging.CRITICAL)

    # ── Callbacks: read the live shared state on every export tick ──────────────
    def open_threats(_options):
        return [Observation(state.app_state.get("threat_count", 0))]

    def open_threats_by_severity(_options):
        counts = {k: 0 for k in _SEVERITIES}
        for t in state.app_state.get("threats", []):
            if t.get("status") == "open":
                sev = t.get("severity", "low")
                counts[sev] = counts.get(sev, 0) + 1
        return [Observation(n, {"severity": s}) for s, n in counts.items()]

    def osi_score(_options):
        osi = state.app_state.get("osi") or {}
        return [Observation(float(osi.get("score") or 0))]

    def osi_layer_grade(_options):
        osi = (state.app_state.get("osi") or {}).get("report") or {}
        out = []
        for l in osi.get("layers", []):
            if l.get("checked"):
                out.append(Observation(float(_GRADE_VAL.get(l.get("grade"), -1)),
                                       {"layer": str(l.get("number")), "name": str(l.get("name", ""))}))
        return out

    def vpn_active(_options):    return [Observation(1 if state.app_state.get("vpn_active") else 0)]
    def shield_active(_options): return [Observation(1 if state.app_state.get("shield_active") else 0)]

    def _stat(key):
        return lambda _o: [Observation(state.app_state.get("stats", {}).get(key, 0))]

    def _footprint(key):
        return lambda _o: [Observation((state.app_state.get("footprint") or {}).get(key, 0) or 0)]

    try:
        exporter = OTLPMetricExporter()          # reads OTEL_* env vars automatically
        reader   = PeriodicExportingMetricReader(exporter, export_interval_millis=15000)
        provider = MeterProvider(metric_readers=[reader],
                                 resource=Resource.create({"service.name": "cyberofficer"}))
        metrics.set_meter_provider(provider)
        m = provider.get_meter("cyberofficer")

        # Gauges (current state)
        m.create_observable_gauge("cyberofficer_open_threats", callbacks=[open_threats],
                                  description="Currently open threats")
        m.create_observable_gauge("cyberofficer_open_threats_by_severity", callbacks=[open_threats_by_severity],
                                  description="Open threats by severity")
        m.create_observable_gauge("cyberofficer_osi_score", callbacks=[osi_score],
                                  description="OSI posture score (0-100)")
        m.create_observable_gauge("cyberofficer_osi_layer_grade", callbacks=[osi_layer_grade],
                                  description="Per-layer health (0=weak,1=ok,2=strong)")
        m.create_observable_gauge("cyberofficer_vpn_active", callbacks=[vpn_active],
                                  description="VPN connected (1=yes)")
        m.create_observable_gauge("cyberofficer_shield_active", callbacks=[shield_active],
                                  description="Shield filter on (1=yes)")
        m.create_observable_gauge("cyberofficer_brokers_found", callbacks=[_footprint("brokers_found")],
                                  description="Data brokers holding the user's data")
        m.create_observable_gauge("cyberofficer_breach_count", callbacks=[_footprint("breach_count")],
                                  description="Known breaches the email appears in")

        # Counters (cumulative totals)
        m.create_observable_counter("cyberofficer_threats_found_total", callbacks=[_stat("threats_found")],
                                    description="Total threats ever detected")
        m.create_observable_counter("cyberofficer_threats_resolved_total", callbacks=[_stat("threats_resolved")],
                                    description="Total threats resolved")
        m.create_observable_counter("cyberofficer_emails_scanned_total", callbacks=[_stat("emails_scanned")],
                                    description="Total emails scanned")
        m.create_observable_counter("cyberofficer_files_scanned_total", callbacks=[_stat("files_scanned")],
                                    description="Total files scanned")
        return _set_status(True, "pushing to Grafana Cloud every 15s", endpoint)
    except Exception as e:
        return _set_status(False, f"failed to start: {e}", endpoint)
