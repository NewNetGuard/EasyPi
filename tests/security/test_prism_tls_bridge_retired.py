"""The TLS Endpoint Bridge / Chrome observer experiment is gone for good.

It was removed in 1.1.14: no code, units, dependencies or install step may
remain, and the installer retires what older versions left on a system.
"""
from __future__ import annotations

import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def _tracked(*paths: str) -> list[str]:
    out = subprocess.run(["git", "ls-files", "--", *paths], cwd=ROOT, capture_output=True, text=True, check=True)
    return out.stdout.split()


def test_no_bridge_sources_units_or_scripts_remain():
    assert _tracked(
        "prism_tls_bridge",
        "templates/systemd/easypi-prism-chrome.service",
        "templates/systemd/easypi-prism-endpoint-bridge.socket",
        "templates/systemd/easypi-prism-endpoint-bridge@.service",
        "scripts/settings/setup_prism_chrome.sh",
        "backend/app/services/chrome_bridge_service.py",
        "tests/acceptance/prism_tls_lab",
    ) == []


def test_backend_binary_no_longer_embeds_the_bridge():
    entry = (ROOT / "backend/packaging/run_backend.py").read_text(encoding="utf-8")
    spec = (ROOT / "backend/packaging/easypi-backend.spec").read_text(encoding="utf-8")
    build = (ROOT / "backend/packaging/build_binary.sh").read_text(encoding="utf-8")
    for text in (entry, spec, build):
        assert "prism_tls_bridge" not in text and "--prism-tls" not in text
    for dep in ("aioquic", "pylsqpack"):
        assert dep not in spec


def test_bridge_only_dependencies_are_dropped():
    for name in ("backend/requirements.txt", "backend/requirements.lock", "backend/requirements-dev.lock"):
        text = (ROOT / name).read_text(encoding="utf-8")
        for dep in ("aioquic==", "pylsqpack==", "service-identity==", "pyopenssl=="):
            assert dep not in text, f"{dep} still in {name}"


def test_installer_stops_installing_and_retires_old_artifacts():
    install = (ROOT / "install.sh").read_text(encoding="utf-8")
    assert "setup_prism_endpoint_bridge" not in install
    assert 'cp -rf "${BASE_DIR}/prism_tls_bridge"' not in install
    retire = install[install.index("retire_prism_tls_bridge() {"):install.index("retire_prism_experiments() {")]
    for artifact in (
        "easypi-prism-endpoint-bridge.socket",
        "easypi-prism-endpoint-bridge@.service",
        "easypi-prism-chrome.service",
        "/etc/easypi/chrome-bridge.json",
        "/etc/default/easypi-prism-endpoint-bridge",
        "/run/easypi-prism-tls",
        '"${EASYPI_PREFIX:?}/prism_tls_bridge"',
        "userdel easypi-prism-tls",
    ):
        assert artifact in retire
    # Only a system account is removed, never a same-named administrator login.
    assert '"$uid" -gt 0 && "$uid" -lt 1000' in retire
    experiments = install[install.index("retire_prism_experiments() {"):]
    assert "retire_prism_tls_bridge" in experiments[: experiments.index("\n}\n")]


def test_ci_no_longer_lints_the_removed_package():
    ci = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    assert "prism_tls_bridge" not in ci
