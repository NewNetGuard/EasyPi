"""Camera discovery scans a typed IP, range or subnet, not only multicast.

Regression: a camera on another subnet (reachable via the router) never
answered the unicast WS-Discovery Probe, although its ONVIF device service
answered GetSystemDateAndTime on port 80 -- so "Scan network" reported nothing.
The directed scan now asks the ONVIF service itself and lists RTSP-only hosts,
with every address passing the SSRF guard first.
"""
from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from types import SimpleNamespace

import pytest
from pydantic import ValidationError

from app.schemas.ptz import PTZDiscoverRequest
from app.services.ptz import discovery, ssrf

ONVIF_OK = (
    b'<?xml version="1.0" encoding="UTF-8"?>'
    b'<SOAP-ENV:Envelope xmlns:SOAP-ENV="http://www.w3.org/2003/05/soap-envelope" '
    b'xmlns:tds="http://www.onvif.org/ver10/device/wsdl"><SOAP-ENV:Body>'
    b"<tds:GetSystemDateAndTimeResponse><tds:SystemDateAndTime/></tds:GetSystemDateAndTimeResponse>"
    b"</SOAP-ENV:Body></SOAP-ENV:Envelope>"
)
SOAP_FAULT = (
    b'<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body>'
    b"<s:Fault><s:Reason>nope</s:Reason></s:Fault></s:Body></s:Envelope>"
)
XXE = (
    b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]>'
    b'<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body>'
    b"<GetSystemDateAndTimeResponse>&e;</GetSystemDateAndTimeResponse></s:Body></s:Envelope>"
)


# --- target expansion ------------------------------------------------------------

@pytest.mark.parametrize(
    "spec,expected",
    [
        ("192.168.1.13", ["192.168.1.13"]),
        ("192.168.1.10-12", ["192.168.1.10", "192.168.1.11", "192.168.1.12"]),
        ("192.168.1.254-192.168.2.1", ["192.168.1.254", "192.168.1.255", "192.168.2.0", "192.168.2.1"]),
        ("192.168.1.0/30", ["192.168.1.1", "192.168.1.2"]),
        ("  ", []),
    ],
)
def test_expand_targets(spec, expected):
    assert discovery.expand_targets(spec) == expected


def test_expand_full_slash_24_is_allowed():
    hosts = discovery.expand_targets("192.168.1.0/24")
    assert len(hosts) == 254 and hosts[0] == "192.168.1.1" and hosts[-1] == "192.168.1.254"


@pytest.mark.parametrize(
    "spec", ["192.168.1.0/23", "10.0.0.1-10.0.2.0", "192.168.1.50-10", "not-an-ip", "fd00::/120", "192.168.1.300"]
)
def test_expand_rejects_oversized_or_malformed(spec):
    with pytest.raises(ValueError):
        discovery.expand_targets(spec)


def test_schema_validates_target():
    assert PTZDiscoverRequest(target=" 192.168.1.0/24 ").target == "192.168.1.0/24"
    with pytest.raises(ValidationError):
        PTZDiscoverRequest(target="192.168.0.0/16")
    with pytest.raises(ValidationError):
        PTZDiscoverRequest(target="x" * 65)


def test_ssrf_guard_drops_public_and_own_addresses(monkeypatch):
    own = {ssrf.ipaddress.ip_address("192.168.1.2")}
    monkeypatch.setattr(ssrf, "own_ip_addresses", lambda refresh=False: own)
    got = discovery.safe_targets(["192.168.1.1", "192.168.1.2", "8.8.8.8", "127.0.0.1", "169.254.1.1"])
    assert got == ["192.168.1.1"]


# --- ONVIF response recognition --------------------------------------------------

def test_onvif_response_recognition():
    assert discovery.is_onvif_datetime_response(ONVIF_OK)
    assert not discovery.is_onvif_datetime_response(SOAP_FAULT)
    assert not discovery.is_onvif_datetime_response(b"<html><body>login</body></html>")
    assert not discovery.is_onvif_datetime_response(XXE)  # defused parser refuses entities
    assert not discovery.is_onvif_datetime_response(b"")


class _Handler(BaseHTTPRequestHandler):
    mode = "ok"

    def do_POST(self):  # noqa: N802
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length)
        assert b"GetSystemDateAndTime" in body and self.path == "/onvif/device_service"
        if self.mode == "ok":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(ONVIF_OK)
        elif self.mode == "auth":
            self.send_response(401)
            self.end_headers()
        else:  # redirect must not be followed
            self.send_response(302)
            self.send_header("Location", "http://127.0.0.1:1/onvif/device_service")
            self.end_headers()

    def log_message(self, *args):
        pass


@pytest.mark.parametrize("mode,expected", [("ok", True), ("auth", False), ("redirect", False)])
def test_onvif_http_probe_against_real_server(mode, expected):
    handler = type("H", (_Handler,), {"mode": mode})
    server = HTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        assert discovery._onvif_http_probe("127.0.0.1", server.server_address[1]) is expected
    finally:
        server.shutdown()
        server.server_close()


# --- full scan merge -------------------------------------------------------------

def test_scan_merges_wsd_http_and_rtsp_only(monkeypatch):
    monkeypatch.setattr(ssrf, "own_ip_addresses", lambda refresh=False: set())
    wsd_dev = {"ip": "192.168.1.11", "onvif_port": 8000, "xaddr": "x", "name": "Gate", "hardware": "H"}
    monkeypatch.setattr(
        discovery, "discover",
        lambda timeout=None, targets=None, interface=None: discovery.DiscoveryResult(
            [wsd_dev], probes_sent=4, transport_errors=[], receive_failed=False),
    )
    open_ports = {("192.168.1.13", 80), ("192.168.1.13", 554), ("192.168.1.12", 554),
                  ("192.168.1.11", 554), ("192.168.1.11", 8000)}
    touched = []

    def fake_open(ip, port, timeout=None):
        touched.append(ip)
        return (ip, port) in open_ports

    monkeypatch.setattr(discovery, "_tcp_open", fake_open)
    monkeypatch.setattr(discovery, "_onvif_http_probe", lambda ip, port, timeout=None: (ip, port) == ("192.168.1.13", 80)
                        or (ip, port) == ("192.168.1.11", 8000))

    result = discovery.scan("192.168.1.10-13")

    assert result["scanned"] == 4
    assert [(d["ip"], d["onvif_port"]) for d in result["devices"]] == [("192.168.1.11", 8000), ("192.168.1.13", 80)]
    assert result["devices"][0]["name"] == "Gate"                  # WS-Discovery data wins
    assert result["devices"][1]["xaddr"] == "http://192.168.1.13:80/onvif/device_service"
    assert result["rtsp_only"] == [{"ip": "192.168.1.12", "rtsp_port": 554}]  # ONVIF hosts not repeated


def test_scan_never_probes_blocked_addresses(monkeypatch):
    monkeypatch.setattr(ssrf, "own_ip_addresses", lambda refresh=False: set())
    monkeypatch.setattr(ssrf, "allowed_networks", lambda: [ssrf.ipaddress.ip_network("192.168.1.0/30")])
    monkeypatch.setattr(
        discovery, "discover",
        lambda timeout=None, targets=None, interface=None: discovery.DiscoveryResult(
            [], probes_sent=1, transport_errors=[], receive_failed=False),
    )
    touched = set()
    monkeypatch.setattr(discovery, "_tcp_open", lambda ip, port, timeout=None: touched.add(ip) or False)
    result = discovery.scan("192.168.1.0/29")  # .1-.6, only .1-.2 (and .3) inside the allowed /30
    assert touched <= {"192.168.1.1", "192.168.1.2", "192.168.1.3"}
    assert result["scanned"] == len(touched)


def test_scan_respects_allowed_ports(monkeypatch):
    monkeypatch.setattr(ssrf, "own_ip_addresses", lambda refresh=False: set())
    monkeypatch.setattr(discovery, "allowed_ports", lambda: {80})
    monkeypatch.setattr(
        discovery, "discover",
        lambda timeout=None, targets=None, interface=None: discovery.DiscoveryResult(
            [], probes_sent=1, transport_errors=[], receive_failed=False),
    )
    ports = set()
    monkeypatch.setattr(discovery, "_tcp_open", lambda ip, port, timeout=None: ports.add(port) or False)
    discovery.scan("192.168.1.13")
    assert ports == {80}


def test_endpoint_uses_directed_scan(monkeypatch):
    from app.api.v1.endpoints import camera_ptz

    specs = []
    rate_limited = []
    monkeypatch.setattr(camera_ptz, "check_ptz_rate_limit", lambda *a, **k: rate_limited.append(k))

    def fake_scan(spec):
        specs.append(spec)
        return {"devices": [{"ip": "192.168.1.13", "onvif_port": 80}], "rtsp_only": [],
                "scanned": 254, "transport_ok": True}

    monkeypatch.setattr(camera_ptz.discovery, "scan", fake_scan)
    user = SimpleNamespace(id=1)
    out = camera_ptz.ptz_discover(PTZDiscoverRequest(target="192.168.1.0/24"), user=user)
    assert out == {"devices": [{"ip": "192.168.1.13", "onvif_port": 80}], "count": 1, "rtsp_only": [], "scanned": 254}
    camera_ptz.ptz_discover(PTZDiscoverRequest(ip="192.168.1.13"), user=user)  # legacy single-IP form
    camera_ptz.ptz_discover(None, user=user)                                    # multicast only
    assert specs == ["192.168.1.0/24", "192.168.1.13", None]
    assert all(k.get("limit_name") == "ptz_discover" for k in rate_limited) and len(rate_limited) == 3
