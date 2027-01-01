"""Tests — build a synthetic vulnerable image and assert LayerLeak finds the
deleted secrets. Run with:  python -m pytest   (or  python tests/test_layerleak.py)."""
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from layerleak.scanner import scan_image          # noqa: E402
from layerleak.report import sarif_report, text_report  # noqa: E402
from tests.fixtures import build_demo_image         # noqa: E402


def _scan():
    tmp = os.path.join(tempfile.gettempdir(), "layerleak_demo.tar")
    build_demo_image(tmp)
    return scan_image(tmp)


def test_finds_deleted_private_key():
    scan = _scan()
    hits = {r.path: r for r in scan.results}
    assert "app/deploy_key" in hits
    r = hits["app/deploy_key"]
    assert r.deleted is True
    assert r.deleted_in_layer == 1
    assert any(f.rule == "private-key-block" for f in r.findings)


def test_decodes_base64_deleted_flag():
    scan = _scan()
    r = next(r for r in scan.results if r.path == "app/flag.b64")
    assert r.deleted is True
    assert any(f.rule == "base64-encoded-secret" and f.decoded for f in r.findings)


def test_finds_live_api_key():
    scan = _scan()
    r = next(r for r in scan.results if r.path == "app/config")
    assert any(f.rule in ("env-secret-line", "stripe-secret-key") for f in r.findings)


def test_deleted_secret_count_and_exit_signal():
    scan = _scan()
    assert scan.deleted_secret_count >= 2           # deploy_key + flag.b64


def test_reports_render():
    scan = _scan()
    txt = text_report(scan)
    assert "DELETED-BUT-RECOVERABLE" in txt
    assert '"version": "2.1.0"' in sarif_report(scan)


if __name__ == "__main__":
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
            print(f"ok  {name}")
    print("all tests passed")
