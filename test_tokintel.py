"""Offline tests for the security-critical and parsing paths.

Stdlib unittest only: no pytest, no network, no fixtures. Every case here runs
without touching TikTok or any platform. The SSRF-guard cases use numeric hosts,
so nothing is looked up over DNS. Run:

    python -m unittest test_tokintel -v
"""
import ipaddress
import os
import re
import socket
import unittest
from urllib.parse import urlparse

import tiktok_created as tk
import tiktok_ui as ui


class TestClean(unittest.TestCase):
    def test_strips_c0_and_c1_control_bytes(self):
        # A C0 OSC-52 clipboard-write attempt and a NUL must not survive to output.
        self.assertEqual(tk._clean("a\x1b]52;c;evil\x07b\x00c"), "a]52;c;evilbc")
        # The 8-bit C1 CSI (U+009B) and OSC (U+009D) must be stripped too.
        self.assertEqual(tk._clean("x\x9b31mred\x9d0;boom\x9c"), "x31mred0;boom")

    def test_ui_strips_the_same_control_bytes(self):
        # The Rich UI keeps its own copy of the table; it must not drift from the CLI's.
        self.assertEqual(ui._CTRL_BYTES, tk._CTRL_BYTES)
        self.assertEqual(ui._safe("a\x1b]52;c;evil\x07b\x9b31mc"), "a]52;c;evilb31mc")

    def test_link_label_from_an_unknown_host_is_stripped(self):
        # An unrecognized host is shown as the label, and it comes from a page
        # the looked-up account controls.
        label = tk._label_for_link("https://\x9b2j\x1bc.example.org/x")
        self.assertEqual(label, "2jc.example.org")

    def test_passthrough_non_string(self):
        self.assertEqual(tk._clean(1234), 1234)
        self.assertIsNone(tk._clean(None))


class TestIsWebUrl(unittest.TestCase):
    def test_only_http_https_are_clickable(self):
        for ok in ("http://x.com", "https://x.com", "HTTPS://X.com"):
            self.assertTrue(tk._is_web_url(ok), ok)
        for bad in ("file:///etc/passwd", "javascript:alert(1)", "ssh://host",
                    "smb://share", "x.com", "", None, 123):
            self.assertFalse(tk._is_web_url(bad), repr(bad))


class TestSafeResolve(unittest.TestCase):
    def test_rejects_internal_addresses(self):
        # Numeric hosts skip DNS, so these run offline and cover the SSRF guard.
        for host in ("127.0.0.1", "10.0.0.1", "192.168.1.1", "169.254.169.254",
                     "100.64.0.1", "100.100.100.200",   # carrier-grade NAT range
                     "224.0.0.1", "239.255.255.250",    # IPv4 multicast
                     "ff02::1",                         # IPv6 multicast
                     "64:ff9b::7f00:1",                 # NAT64 wrapping 127.0.0.1
                     "64:ff9b::c0a8:101",               # NAT64 wrapping 192.168.1.1
                     "::ffff:127.0.0.1", "::127.0.0.1", # IPv4-mapped / -compatible loopback
                     "2002:7f00:1::",                   # 6to4 wrapping 127.0.0.1
                     "198.18.0.1", "192.0.2.1", "2001:db8::1", "0.1.2.3", "::",
                     "fec0::1", "fd00::1", "::1",       # site-local / ULA / loopback v6
                     "0.0.0.0", ""):
            self.assertIsNone(tk._safe_resolve(host), host)

    def test_accepts_public_address(self):
        self.assertEqual(tk._safe_resolve("1.1.1.1"), "1.1.1.1")
        self.assertEqual(tk._safe_resolve("2606:4700:4700::1111"), "2606:4700:4700::1111")


class TestDnsPin(unittest.TestCase):
    def setUp(self):
        # Swap in a recording resolver, so these never touch real DNS even if
        # the pin regresses: the test then fails on the recorded host instead.
        self.asked = []
        self.real = socket.getaddrinfo

        def fake(host, *args, **kwargs):
            self.asked.append(host)
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (host, 443))]

        self.fake = fake
        socket.getaddrinfo = fake
        self.addCleanup(setattr, socket, "getaddrinfo", self.real)

    def test_idn_host_is_fetched_and_pinned_under_one_ascii_name(self):
        # The HTTP stack resolves the punycode form of an internationalized host,
        # so the URL is rewritten to that form first and the pin is keyed to it.
        url, host = tk._ascii_host_url("https://user:pw@M\u00fcnchen.de:8443/a?b=1")
        self.assertEqual(host, "xn--mnchen-3ya.de")
        self.assertEqual(url, "https://xn--mnchen-3ya.de:8443/a?b=1")
        with tk._pinned_dns(host, "93.184.216.34"):
            socket.getaddrinfo("xn--mnchen-3ya.de", 443)
            socket.getaddrinfo("XN--MNCHEN-3YA.DE.", 443)      # case / trailing dot
            socket.getaddrinfo(b"xn--mnchen-3ya.de", 443)      # bytes form
            socket.getaddrinfo(bytearray(b"xn--mnchen-3ya.de"), 443)
            socket.getaddrinfo(b"xn--mnchen-3ya\xff.de", 443)  # a different name
        self.assertEqual(self.asked, ["93.184.216.34"] * 4 + [b"xn--mnchen-3ya\xff.de"])
        self.assertEqual(tk._ascii_host_url("https://example.com:0/")[0],
                         "https://example.com:0/")

    def test_other_hosts_are_not_pinned(self):
        # A lookup for any other name inside the window (a proxy, say) must
        # resolve normally, never be pointed at the fetched host's address.
        with tk._pinned_dns("example.com", "93.184.216.34"):
            socket.getaddrinfo("proxy.example.net", 8080)
            socket.getaddrinfo("notexample.com", 443)
        self.assertEqual(self.asked, ["proxy.example.net", "notexample.com"])

    def test_only_https_urls_with_a_host_are_fetched(self):
        for bad in ("http://example.com/", "ftp://example.com/", "https:///x",
                    "example.com", "", "https://exa mple.com\u3002\u3002/",
                    # Hosts with anything but hostname characters are refused.
                    "https://[2606:4700:4700::1111%25en0]/",
                    "https://[localhost:80]/", "https://../", "https://./x",
                    "https://[v1.example.com]/", "https://u@[example.com]:8443/",
                    "https://127.0.0.1\\a.example.com/",
                    "https://intranet.example\\a.example.com/",
                    "https://a.example.com%2f@b.example.com\\c/"):
            self.assertEqual(tk._ascii_host_url(bad), (None, None), repr(bad))
        self.assertEqual(tk._ascii_host_url("https://Example.com/x"),
                         ("https://example.com/x", "example.com"))
        self.assertEqual(tk._ascii_host_url("https://[2606:4700:4700::1111]/x"),
                         ("https://[2606:4700:4700::1111]/x", "2606:4700:4700::1111"))

    def test_pin_is_removed_afterwards(self):
        with tk._pinned_dns("example.com", "93.184.216.34"):
            self.assertIsNot(socket.getaddrinfo, self.fake)
        self.assertIs(socket.getaddrinfo, self.fake)

    def test_pin_is_removed_when_the_request_raises(self):
        with self.assertRaises(RuntimeError):
            with tk._pinned_dns("example.com", "93.184.216.34"):
                raise RuntimeError("request failed")
        self.assertIs(socket.getaddrinfo, self.fake)


class _Resp:
    def __init__(self, status, headers=None, body=b""):
        self.status_code, self.headers, self.body = status, headers or {}, body

    def iter_content(self, _size):
        yield self.body

    def close(self):
        pass


class _Session:
    """Stands in for requests.Session. Records each URL asked for, whether
    redirects were left to the HTTP library, and the address the URL's host
    resolves to at the moment of the request (what a real connect would use)."""

    def __init__(self, *responses):
        self.responses, self.calls, self.auths = list(responses), [], []

    def get(self, url, **kwargs):
        self.auths.append(kwargs.get("auth"))
        ip = socket.getaddrinfo(urlparse(url).hostname, 443)[0][4][0]
        self.calls.append((url, kwargs.get("allow_redirects"), ip))
        return self.responses.pop(0)


class TestGuardedFetchers(unittest.TestCase):
    PUBLIC = "93.184.216.34"

    def setUp(self):
        # An offline resolver that behaves like a hostile one: every name gets its
        # own public address the first time it is looked up (93.184.216.34, then
        # .35, ...) and loopback after that.
        seen = []

        def fake(host, *args, **kwargs):
            host = host.decode() if isinstance(host, bytes) else host
            try:
                ipaddress.ip_address(host)
                ip = host
            except ValueError:
                ip = "127.0.0.1" if host in seen else f"93.184.216.{34 + len(seen)}"
                seen.append(host)
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 443))]

        real = socket.getaddrinfo
        socket.getaddrinfo = fake
        self.addCleanup(setattr, socket, "getaddrinfo", real)

    def test_html_fetch_uses_the_ascii_host_and_the_checked_address(self):
        sess = _Session(_Resp(200, {"Content-Type": "text/html"}, b"<html>ok</html>"))
        got = tk._fetch_public_html("https://m\u00fcnchen.de/p?q=1", sess)
        self.assertEqual(got, ("https://xn--mnchen-3ya.de/p?q=1", "<html>ok</html>"))
        self.assertEqual(sess.calls, [("https://xn--mnchen-3ya.de/p?q=1", False, self.PUBLIC)])

    def test_html_fetch_rechecks_every_redirect_hop(self):
        sess = _Session(_Resp(302, {"Location": "https://b\u00fccher.de/x"}),
                        _Resp(200, {"Content-Type": "text/html"}, b"hi"))
        got = tk._fetch_public_html("https://example.com/", sess)
        self.assertEqual(got, ("https://xn--bcher-kva.de/x", "hi"))
        self.assertEqual(sess.calls, [("https://example.com/", False, self.PUBLIC),
                                      ("https://xn--bcher-kva.de/x", False, "93.184.216.35")])

    def test_fetchers_stop_at_a_redirect_to_an_internal_or_plain_http_address(self):
        # A fresh host each time, since this resolver answers a name publicly once.
        for n, location in enumerate(("https://127.0.0.1/", "http://example.org/",
                                      "https://10.0.0.1/x")):
            sess = _Session(_Resp(302, {"Location": location}), _Resp(200))
            self.assertEqual(tk._fetch_public_html(f"https://a{n}.example.com/", sess),
                             (None, None))
            self.assertEqual(len(sess.calls), 1, location)
            sess = _Session(_Resp(302, {"Location": location}), _Resp(200))
            self.assertIsNone(tk._fetch_image_bytes(f"https://b{n}.example.com/a.png", sess))
            self.assertEqual(len(sess.calls), 1, location)

    def test_image_fetch_uses_the_ascii_host_and_the_checked_address(self):
        sess = _Session(_Resp(200, {"Content-Type": "image/png"}, b"\x89PNG"))
        self.assertEqual(tk._fetch_image_bytes("https://m\u00fcnchen.de/a.png", sess), b"\x89PNG")
        self.assertEqual(sess.calls, [("https://xn--mnchen-3ya.de/a.png", False, self.PUBLIC)])

    def test_fetchers_never_let_the_http_library_pick_a_saved_login(self):
        # An explicit no-op auth on every hop keeps ~/.netrc logins away from
        # hosts a profile chose.
        sess = _Session(_Resp(302, {"Location": "https://example.org/x"}),
                        _Resp(200, {"Content-Type": "text/html"}, b"hi"))
        tk._fetch_public_html("https://example.com/", sess)
        img = _Session(_Resp(200, {"Content-Type": "image/png"}, b"\x89PNG"))
        tk._fetch_image_bytes("https://example.net/a.png", img)
        self.assertEqual(sess.auths + img.auths, [tk._no_auth] * 3)
        self.assertEqual(tk._no_auth("req"), "req")

    def test_fetchers_refuse_a_host_that_resolves_to_an_internal_address(self):
        sess = _Session(_Resp(200, {"Content-Type": "text/html"}, b"x"))
        self.assertEqual(tk._fetch_public_html("https://192.168.1.1/", sess), (None, None))
        self.assertIsNone(tk._fetch_image_bytes("https://127.0.0.1/a.png", sess))
        self.assertEqual(sess.calls, [])


class TestSnowflakeAndClassify(unittest.TestCase):
    def test_decode_snowflake_bounds(self):
        self.assertIsNone(tk.decode_snowflake(107955))       # small user id, not a date
        self.assertIsNone(tk.decode_snowflake("not a number"))
        ts = tk.decode_snowflake(7000000000000000000)        # a real recent video id
        self.assertIsNotNone(ts)
        self.assertGreaterEqual(ts or 0, tk._SNOWFLAKE_MIN_TS)

    def test_classify(self):
        self.assertEqual(tk.classify("https://www.tiktok.com/@tiktok/video/7000000000000000000"),
                         ("video", "7000000000000000000"))
        self.assertEqual(tk.classify("https://www.tiktok.com/@tiktok"), ("user", "tiktok"))
        self.assertEqual(tk.classify("@tiktok"), ("user", "tiktok"))
        self.assertEqual(tk.classify("12345"), ("user", "12345"))   # small all-digit handle
        self.assertEqual(tk.classify("7000000000000000000")[0], "id")


class TestLockFile(unittest.TestCase):
    def test_test_lock_matches_requirements(self):
        # requirements-test.txt is the hashed lock the workflow installs for these
        # tests. Its top-level pins must not drift from what users install.
        here = os.path.dirname(os.path.abspath(__file__))

        def pins(name):
            with open(os.path.join(here, name), encoding="utf-8") as fh:
                found = re.findall(r"^([A-Za-z0-9._-]+)==([^\s\\]+)", fh.read(), re.M)
            return {pkg.lower(): ver for pkg, ver in found}

        wanted, locked = pins("requirements.txt"), pins("requirements-test.txt")
        for pkg in ("requests", "colorama", "rich"):
            self.assertIn(pkg, wanted)
            self.assertEqual(locked.get(pkg), wanted[pkg], pkg)


if __name__ == "__main__":
    unittest.main()
