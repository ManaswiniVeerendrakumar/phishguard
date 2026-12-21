"""Browser-extension checks: manifest least-privilege, file consistency, JS syntax and behaviour of the pure helpers (needs node)."""
import json
import shutil
import subprocess
from pathlib import Path

import pytest

EXT = Path(__file__).resolve().parents[1] / "browser_extension"
NODE = shutil.which("node")


@pytest.fixture(scope="module")
def manifest():
    return json.loads((EXT / "manifest.json").read_text())


def test_manifest_v3_and_minimal_permissions(manifest):
    assert manifest["manifest_version"] == 3
    assert set(manifest["permissions"]) <= {"storage", "webNavigation", "notifications", "activeTab", "scripting"}
    assert "tabs" not in manifest["permissions"] and "history" not in manifest["permissions"] and "cookies" not in manifest["permissions"]
    assert "content_scripts" not in manifest                                   # no always-on page injection
    hosts = manifest["host_permissions"]
    assert hosts and all(h.startswith(("http://127.0.0.1", "http://localhost")) for h in hosts)    # backend only, no <all_urls>
    assert "<all_urls>" not in json.dumps(manifest["host_permissions"])
    assert "unsafe-eval" not in manifest["content_security_policy"]["extension_pages"]


def test_referenced_files_exist(manifest):
    assert (EXT / manifest["background"]["service_worker"]).is_file()
    assert (EXT / manifest["action"]["default_popup"]).is_file()
    popup = (EXT / "popup.html").read_text()
    for ref in ("styles.css", "shared.js", "popup.js"):
        assert ref in popup and (EXT / ref).is_file()
    assert (EXT / "content.js").is_file() and (EXT / manifest["icons"]["48"]).is_file()
    assert "<script>" not in popup and "onclick=" not in popup                  # MV3 CSP: no inline script


def test_no_silent_page_collection_or_history_storage():
    bg = (EXT / "background.js").read_text()
    assert "executeScript" not in bg and "outerHTML" not in bg                  # page content only via explicit popup click
    assert "history" not in bg.lower().replace("browsing history", "")
    assert "frameId !== 0" in bg                                                # top-level navigations only
    content = (EXT / "content.js").read_text()
    assert "fetch(" not in content and "XMLHttpRequest" not in content        # content script never transmits anything


@pytest.mark.skipif(not NODE, reason="node not installed")
@pytest.mark.parametrize("name", ["background.js", "content.js", "popup.js", "shared.js"])
def test_js_syntax(name):
    r = subprocess.run([NODE, "--check", str(EXT / name)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr


@pytest.mark.skipif(not NODE, reason="node not installed")
def test_sanitize_and_private_host_logic():
    script = """
    const s = require(process.argv[1]);
    const out = {
      stripped: s.sanitizeUrl('https://user:pw@Example.com/a/b?token=1#frag', true),
      kept: s.sanitizeUrl('https://example.com/a?x=1', false),
      priv: ['http://192.168.1.1/', 'http://10.1.2.3/', 'http://127.0.0.1/', 'http://localhost/', 'http://intranet/', 'http://[::1]/', 'http://a.internal/'].map(u => s.sanitizeUrl(u, true)),
      schemes: ['chrome://settings', 'file:///etc/passwd', 'ftp://x.com', 'about:blank', 'javascript:1', 'not a url'].map(u => s.sanitizeUrl(u, true)),
      allow: [s.isAllowlisted('A.example.com', ['a.example.com']), s.isAllowlisted('b.example.com', ['a.example.com'])],
    };
    console.log(JSON.stringify(out));
    """
    r = subprocess.run([NODE, "-e", script, str(EXT / "shared.js")], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout)
    assert out["stripped"] == "https://example.com/a/b"          # credentials, query and fragment removed
    assert out["kept"] == "https://example.com/a?x=1"
    assert out["priv"] == [None] * 7 and out["schemes"] == [None] * 6
    assert out["allow"] == [True, False]
