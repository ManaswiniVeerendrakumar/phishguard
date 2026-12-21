"""Feature extraction, URL validation / SSRF guards."""
import pytest

from backend.security.url_validation import (URLValidationError, assert_public_destination, is_public_ip, resolve_public_addresses,
                                              validate_scan_url)
from ml_engine.feature_extraction.url_features import extract_url_features, to_ordered_vector
from ml_engine.feature_extraction.webpage_features import (PAGE_FEATURE_NAMES, extract_webpage_features,
                                                           extract_webpage_features_from_url, sanitize_page_features)
from ml_engine.preprocessing.prepare_features import URL_FEATURES


def test_url_features_basic():
    f = extract_url_features("https://a.b.example.com/login?next=x&y=1")
    assert f["IsHTTPS"] == 1 and f["NoOfSubDomain"] == 3 and f["NoOfQMarkInURL"] == 1 and f["NoOfAmpersandInURL"] == 1
    assert set(to_ordered_vector("https://example.com")) == set(URL_FEATURES)


def test_url_features_ip_and_obfuscation():
    f = extract_url_features("http://203.0.113.9/%41%42")
    assert f["IsDomainIP"] == 1 and f["NoOfObfuscatedChar"] == 2 and f["IsHTTPS"] == 0


@pytest.mark.parametrize("bad", ["", "   ", None])
def test_url_features_reject_empty(bad):
    with pytest.raises(ValueError):
        extract_url_features(bad)


def test_webpage_features_from_html():
    html = ('<html><head><title>Sign in</title><meta name="viewport" content="x"></head><body>'
            '<form action="https://evil.example/post"><input type="password"><input type="hidden"><input type="submit"></form>'
            '<a href="/a">a</a><a href="#">b</a><a href="https://other.com/x">c</a><iframe></iframe></body></html>')
    f = extract_webpage_features(html, url="https://www.site.com/login")
    assert f["HasPasswordField"] == 1 and f["HasExternalFormSubmit"] == 1 and f["HasHiddenFields"] == 1 and f["NoOfiFrame"] == 1
    assert (f["NoOfSelfRef"], f["NoOfEmptyRef"], f["NoOfExternalRef"]) == (1, 1, 1)
    assert set(f) <= set(PAGE_FEATURE_NAMES)


def test_webpage_extractor_never_fetches():
    with pytest.raises(NotImplementedError):
        extract_webpage_features_from_url("http://127.0.0.1")
    with pytest.raises(TypeError):
        extract_webpage_features(b"bytes")


def test_sanitize_page_features_drops_untrusted():
    out = sanitize_page_features({"HasPasswordField": 1, "URLLength": 5, "evil": 1, "NoOfJS": "abc", "NoOfImage": float("inf"), "NoOfCSS": -3})
    assert out == {"HasPasswordField": 1.0}


# ---------------------------------------------------------------- URL validation / SSRF
def test_validate_ok_and_normalisation():
    v = validate_scan_url("HTTPS://Example.COM:443/Path?q=1#frag")
    assert v.normalized == "https://example.com/Path?q=1" and v.host == "example.com" and not v.has_userinfo


def test_validate_redacts_password_and_flags_userinfo():
    v = validate_scan_url("https://paypal.com:secret@evil.example/login")
    assert "secret" not in v.url and v.has_userinfo and v.host == "evil.example"


def test_validate_punycode():
    v = validate_scan_url("https://bücher.example/")
    assert v.host.startswith("xn--") and v.is_punycode


@pytest.mark.parametrize("bad", [
    "", "example.com/login", "ftp://example.com", "javascript:alert(1)", "file:///etc/passwd", "data:text/html,hi",
    "http://localhost/x", "http://127.0.0.1/", "http://10.0.0.5/", "http://192.168.1.1/", "http://169.254.169.254/latest/meta-data",
    "http://[::1]/", "http://2130706433/", "http://0x7f000001/", "http://0177.0.0.1/", "http://intranet/", "http://app.internal/",
    "https://exa mple.com/", "https://example.com/\x00", "http://[fe80::1]/", "http://" + "a" * 70 + ".com/", "https://example.com/" + "a" * 3000,
    "http://[::ffff:127.0.0.1]/",
])
def test_validate_rejects_unsafe(bad):
    with pytest.raises(URLValidationError):
        validate_scan_url(bad)


def test_is_public_ip():
    import ipaddress
    assert is_public_ip(ipaddress.ip_address("8.8.8.8"))
    assert not any(is_public_ip(ipaddress.ip_address(a)) for a in ("10.1.1.1", "127.0.0.1", "169.254.1.1", "224.0.0.1", "0.0.0.0", "::1"))


def test_dns_rebinding_guard(monkeypatch):
    import socket
    def fake(host, port, type=0):
        return [(2, 1, 6, "", ("93.184.216.34", port)), (2, 1, 6, "", ("127.0.0.1", port))]
    monkeypatch.setattr(socket, "getaddrinfo", fake)
    with pytest.raises(URLValidationError):          # one public + one private answer must be refused
        resolve_public_addresses("evil.example")
    monkeypatch.setattr(socket, "getaddrinfo", lambda h, p, type=0: [(2, 1, 6, "", ("93.184.216.34", p))])
    assert assert_public_destination("https://example.com/") == ["93.184.216.34"]
