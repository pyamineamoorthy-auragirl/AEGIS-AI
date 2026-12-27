import asyncio
import json
from pathlib import Path

import pytest

from analysis.live_investigation import (
    SESSION_LIVE_INVESTIGATIONS,
    build_evidence_ledger,
    build_full_3d_graph,
    get_system_diagnostics,
    investigate_batch_iocs,
    investigate_live_ioc,
    save_live_investigation,
)
from analysis.threat_graph import ThreatGraph
from visualization.threat_graph_visualizer import visualize_threat_graph
from webapp import main as webapp_main
from webapp.security import SecurityValidationError, sanitize_ioc_input


async def _asgi_request(
    app,
    method: str,
    path: str,
    query_string: str = "",
    body: bytes = b"",
) -> tuple[int, dict[str, str], bytes]:
    """Execute a real ASGI HTTP call against the FastAPI app."""
    headers = []
    if body:
        headers.append((b"content-type", b"application/json"))
        headers.append((b"content-length", str(len(body)).encode("ascii")))

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method.upper(),
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("ascii"),
        "query_string": query_string.encode("utf-8"),
        "headers": headers,
        "client": ("127.0.0.1", 50000),
        "server": ("127.0.0.1", 8000),
    }

    sent_body = False
    status_code = 500
    resp_headers: dict[str, str] = {}
    chunks: list[bytes] = []

    async def receive():
        nonlocal sent_body
        if not sent_body:
            sent_body = True
            return {"type": "http.request", "body": body, "more_body": False}
        return {"type": "http.disconnect"}

    async def send(message):
        nonlocal status_code, resp_headers
        if message["type"] == "http.response.start":
            status_code = message["status"]
            resp_headers = {
                k.decode("latin-1").lower(): v.decode("latin-1")
                for k, v in message.get("headers", [])
            }
        elif message["type"] == "http.response.body":
            chunks.append(message.get("body", b""))

    await app(scope, receive, send)
    return status_code, resp_headers, b"".join(chunks)


def test_pyvis_library_utf8_and_inlined_js_fixes(tmp_path):
    """Ensure standalone threat_graph_visualizer library preserves UTF-8 and inlines JS cleanly."""
    graph = ThreatGraph()
    graph.add_node("source:feed", "source", "Feed • UTF-8 🛡")
    graph.add_node(
        "ip:203.0.113.42",
        "ip",
        "203.0.113.42",
        properties={
            "is_valid": True,
            "risk_score": 88,
            "risk_level": "high",
            "score_reasons": "UTF-8 evidence → 東京 alert",
        },
    )
    graph.add_edge("source:feed", "ip:203.0.113.42", "OBSERVED_BY")

    out_html = tmp_path / "graph_utf8.html"
    visualize_threat_graph(graph, str(out_html))

    html = out_html.read_text(encoding="utf-8")
    assert "203.0.113.42" in html
    assert "UTF-8 evidence → 東京 alert" in html
    assert '<script src="lib/bindings/utils.js"></script>' not in html
    assert "neighbourhoodHighlight" in html


def test_security_input_sanitization_blocks_xss_sqli_and_unsafe_schemes():
    for bad in [
        "<script>alert(1)</script>",
        "javascript:alert(document.cookie)",
        "<svg onload=alert(1)>",
        "{{7*7}}",
        "1.1.1.1; DROP TABLE users;--",
        "file:///etc/passwd",
        "gopher://127.0.0.1:6379/_INFO",
    ]:
        with pytest.raises(SecurityValidationError):
            sanitize_ioc_input(bad)


def test_live_ad_hoc_ip_offline_fallback_and_3d_subgraph(tmp_path):
    SESSION_LIVE_INVESTIGATIONS.clear()
    result = investigate_live_ioc("45.155.205.233", data_dir=tmp_path, force_offline=True)

    assert result["indicator"] == "45.155.205.233"
    assert result["classification"]["type"] == "ip"
    assert result["classification"]["is_valid"] is True
    assert result["data_origin"] == "user_live"
    assert result["enrichment"]["mode"] == "offline_fallback"
    assert 0 <= result["risk_assessment"]["risk_score"] <= 100
    assert result["risk_assessment"]["is_calibrated_probability"] is False
    assert isinstance(result["risk_assessment"]["score_points"], list)
    assert result["threat_prediction"]["predicted_category"]

    graph_delta = result["graph_delta"]
    groups = {node["group"] for node in graph_delta["nodes"]}
    assert {"ioc", "enrichment", "infrastructure", "prediction", "evidence"}.issubset(groups)
    assert len(graph_delta["edges"]) >= 4


def test_live_ad_hoc_ip_mocked_live_api(tmp_path, monkeypatch):
    SESSION_LIVE_INVESTIGATIONS.clear()
    monkeypatch.setenv("ABUSEIPDB_API_KEY", "test_key_with_sufficient_length_123456")

    def fake_query(ip: str):
        return {
            "ip_address": ip,
            "provider": "AbuseIPDB",
            "abuse_confidence_score": 92.0,
            "total_reports": 140,
            "last_reported_at": "2026-12-16T12:00:00+00:00",
            "country_code": "NL",
            "is_public": True,
            "isp": "Mock Threat ISP",
            "domain": "mock-isp.net",
            "usage_type": "Data Center",
            "is_tor": True,
            "hostnames": [],
            "fetched_at": "2026-12-17T10:00:00+00:00",
        }

    monkeypatch.setattr("analysis.live_investigation._query_abuseipdb_extended", fake_query)

    result = investigate_live_ioc("185.220.101.4", data_dir=tmp_path, force_offline=False)
    assert result["enrichment"]["mode"] == "live_api"
    assert result["risk_assessment"]["risk_score"] == 100.0
    assert result["risk_assessment"]["risk_level"] == "critical"
    vuln_ids = {v["id"] for v in result["vulnerabilities"]}
    assert "VULN-TOR-EXIT" in vuln_ids
    assert "VULN-ABUSE-REPUTATION" in vuln_ids


def test_live_url_ssrf_and_vulnerability_detection(tmp_path):
    SESSION_LIVE_INVESTIGATIONS.clear()
    url_res = investigate_live_ioc("http://198.51.100.77/login/payload.exe", data_dir=tmp_path, force_offline=True)
    assert url_res["classification"]["type"] == "url"
    assert url_res["risk_assessment"]["risk_score"] >= 70
    vuln_ids = {v["id"] for v in url_res["vulnerabilities"]}
    assert {"VULN-HTTP-CLEARTEXT", "VULN-URL-RAW-IP", "VULN-PAYLOAD-VECTOR"}.issubset(vuln_ids)

    ssrf_res = investigate_live_ioc("http://169.254.169.254/latest/meta-data", data_dir=tmp_path, force_offline=True)
    ssrf_vuln_ids = {v["id"] for v in ssrf_res["vulnerabilities"]}
    assert "VULN-SSRF-TARGET" in ssrf_vuln_ids


def test_batch_custom_dataset_investigation(tmp_path):
    SESSION_LIVE_INVESTIGATIONS.clear()
    csv_text = (
        "indicator,source\n"
        "1.1.1.1,dns_test\n"
        "http://198.51.100.77/login/payload.exe,phish_feed\n"
        "evil-c2.tk,hunt_list\n"
    )
    batch = investigate_batch_iocs(csv_text, data_dir=tmp_path, force_offline=True)
    assert batch["submitted_count"] == 3
    assert batch["high_critical_count"] >= 1
    assert batch["vulnerability_count"] >= 2
    assert len(batch["results"]) == 3
    assert len(batch["graph_delta"]["nodes"]) >= 6


def test_save_live_investigation_persists_to_graph_and_ledger(tmp_path):
    SESSION_LIVE_INVESTIGATIONS.clear()
    saved = save_live_investigation("9.9.9.9", data_dir=tmp_path, force_offline=True)
    assert saved["is_saved"] is True

    full_graph = build_full_3d_graph(data_dir=tmp_path, include_live=True)
    assert any(n["label"] == "9.9.9.9" for n in full_graph["nodes"])

    ledger = build_evidence_ledger(data_dir=tmp_path)
    assert any(row["indicator"] == "9.9.9.9" for row in ledger)

    diag = get_system_diagnostics(data_dir=tmp_path)
    assert diag["utf8_encoding_verified"] is True
    assert diag["storage"]["saved_investigations"] == 1


def test_fastapi_3d_only_website_security_and_endpoints(tmp_path, monkeypatch):
    SESSION_LIVE_INVESTIGATIONS.clear()
    monkeypatch.setenv("ABUSEIPDB_API_KEY", "super_secret_do_not_expose_key_99999")

    repo_root = Path(__file__).resolve().parents[1]
    (tmp_path / "processed").mkdir(parents=True)
    (tmp_path / "raw").mkdir(parents=True)
    for fname in ("scored_iocs.csv", "threat_priorities.csv"):
        src = repo_root / "data" / "processed" / fname
        if src.exists():
            (tmp_path / "processed" / fname).write_text(src.read_text(encoding="utf-8"), encoding="utf-8")
    ev_src = repo_root / "data" / "raw" / "threat_evidence.csv"
    if ev_src.exists():
        (tmp_path / "raw" / "threat_evidence.csv").write_text(ev_src.read_text(encoding="utf-8"), encoding="utf-8")

    monkeypatch.setattr(webapp_main, "DATA_ROOT", tmp_path)
    monkeypatch.setattr(webapp_main, "DATA_DIR", tmp_path / "processed")
    monkeypatch.setattr(webapp_main, "SCORED_FILE", tmp_path / "processed" / "scored_iocs.csv")
    monkeypatch.setattr(webapp_main, "PRIORITY_FILE", tmp_path / "processed" / "threat_priorities.csv")

    async def run_checks():
        # 1. Main website HTML, security headers, 3D-only UI, zero secret leak
        s, h, b = await _asgi_request(webapp_main.app, "GET", "/")
        assert s == 200
        assert "utf-8" in h.get("content-type", "").lower()
        assert h.get("x-content-type-options") == "nosniff"
        assert h.get("x-frame-options") == "DENY"
        assert "default-src 'self'" in h.get("content-security-policy", "")

        html = b.decode("utf-8")
        assert "super_secret_do_not_expose_key_99999" not in html
        assert "3D Threat &amp; Evidence Command Graph" in html
        assert 'href="/graph"' not in html
        for required_fn in (
            "graph3dZoomIn",
            "graph3dZoomOut",
            "graph3dResetCamera",
            "toggleAutoOrbit",
            "openKpiDrawer",
            "runBatchInvestigation",
            "ai-arrow-svg",
            "Chakra Petch",
            "Share Tech Mono",
            "JetBrains Mono",
            "hackerMatrixCanvas",
        ):
            assert required_fn in html

        # 2. Retired 2D /graph route must return 404
        s, _, _ = await _asgi_request(webapp_main.app, "GET", "/graph")
        assert s == 404

        # 3. XSS payload blocked at /api/investigate/live
        bad_payload = json.dumps({"indicator": "<script>alert(1)</script>"}).encode("utf-8")
        s, h, _ = await _asgi_request(webapp_main.app, "POST", "/api/investigate/live", body=bad_payload)
        assert s == 400
        assert h.get("cache-control") == "no-store"

        # 4. Batch investigation endpoint
        batch_payload = json.dumps({
            "dataset_text": "1.1.1.1\nhttp://198.51.100.77/login/payload.exe",
            "force_offline": True,
        }).encode("utf-8")
        s, _, b = await _asgi_request(webapp_main.app, "POST", "/api/investigate/batch", body=batch_payload)
        assert s == 200
        batch_data = json.loads(b.decode("utf-8"))
        assert batch_data["submitted_count"] == 2
        assert "super_secret_do_not_expose_key_99999" not in b.decode("utf-8")

        # 5. Dashboard separation + security posture
        s, _, b = await _asgi_request(webapp_main.app, "GET", "/api/dashboard")
        assert s == 200
        dash = json.loads(b.decode("utf-8"))
        assert dash["summary"]["sample_baseline_count"] >= 4
        assert dash["summary"]["user_live_count"] >= 2
        assert dash["security_posture"]["csp_enabled"] is True
        assert "super_secret_do_not_expose_key_99999" not in b.decode("utf-8")

        # 6. Health confirms 3d_only
        s, _, b = await _asgi_request(webapp_main.app, "GET", "/health")
        assert s == 200
        health = json.loads(b.decode("utf-8"))
        assert health["graph_mode"] == "3d_only"

    asyncio.run(run_checks())
