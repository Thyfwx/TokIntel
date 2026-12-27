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


class _Net:
    """A stand-in session that answers from a table and records every request."""

    def __init__(self, status=None, text="", default=404, final=None):
        self.status, self.text, self.default, self.urls = status or {}, text, default, []
        self.auths = []
        self.final = final or {}             # url asked for -> url the reply came from

    def get(self, url, **kwargs):
        self.urls.append(url)
        self.auths.append(kwargs.get("auth"))
        resp = _Resp(self.status.get(url, self.default))
        resp.text = self.text
        resp.url = self.final.get(url, url)
        return resp


class TestBioTextAccounts(unittest.TestCase):
    def setUp(self):
        # A link written in a bio can be followed, which starts with a DNS lookup.
        # Make every lookup fail here so these cases never touch the network.
        def no_dns(*_args, **_kwargs):
            raise socket.gaierror("no DNS in the offline tests")
        real = socket.getaddrinfo
        socket.getaddrinfo = no_dns
        self.addCleanup(setattr, socket, "getaddrinfo", real)

    def found(self, bio):
        return tk._accounts_from_bio_text(bio, _Net())

    def test_these_ordinary_bios_give_no_account(self):
        for bio in ("wife of @john_doe", "fan of @charlidamelio", "CEO of @brandname",
                    "OF @someone", "proud mom of: @kid_account", "kick @bobby out",
                    "part of the @team", "not on pornhub @someone", "onlyfans @someone",
                    "onlyfans: https://example.org/x", "OnlyFans: @alice-smith",
                    "fansly: no", "Nike x @athlete", "OnlyFans: FREE", "onlyfans: 50% off",
                    "onlyfans: in bio", "no onlyfans: ever", "my ex's onlyfans: @jane_doe",
                    "report fake onlyfans: @impersonator", "Mom / of: @my_kid",
                    "wife, of: @john_doe", "I hate pornhub: @seriously",
                    "onlyfans: @mar\u00eda", "IG: @jos\u00e9lopez",
                    "https://gravatar.com/avatar/abc", "https://github.com/a/b",
                    "https://www.youtube.com/redirect?q=https://example.org",
                    "https://www.youtube.com/about", "https://www.youtube.com/watch_videos?v=1",
                    "https://www.youtube.com/subscription_center?add_user=x",
                    "https://www.facebook.com/photos.php?id=1",
                    "https://www.pornhub.com/view_video.php?viewkey=1",
                    "onlyfans: @mari\u0301a", "onlyfans: @alice@example.com",
                    "onlyfans: @al\u0130ce", "OF: @mypage", "mom | of: @my_kid",
                    "CEO\nof: @brandname", "onlyfans: @jane_doe is fake",
                    "fansly: @scammer <- report", "onlyfans: @anna\u200dbell",
                    "https://gravatar.com//avatar/abc", "onlyfans: @mypage",
                    "gamer | Fansly: @mypage", "links\nonlyfans: @mypage",
                    "NOT ME | onlyfans: @fake", "pornhub: @someone"):
            self.assertEqual(self.found(bio), [], bio)

    def test_no_bio_label_points_at_an_adult_site(self):
        for _, _, tmpl in tk._BIO_LABEL_PATTERNS:
            self.assertFalse(tk._is_adult_host(tk._host_of(tmpl)), tmpl)

    def test_underscores_are_part_of_the_name(self):
        self.assertEqual(self.found("IG: @_alice_"),
                         [("Instagram", "https://instagram.com/_alice_")])
        self.assertEqual(self.found("reddit: @alice-"),
                         [("Reddit", "https://www.reddit.com/user/alice-")])
        self.assertEqual(self.found("IG: @alice."), [("Instagram", "https://instagram.com/alice")])

    def test_labels_the_owner_wrote_are_kept(self):
        self.assertEqual(self.found("my page https://onlyfans.com/mypage."),
                         [("OnlyFans", "https://onlyfans.com/mypage")])
        self.assertEqual(self.found("kick: streamer1"),
                         [("Kick", "https://kick.com/streamer1")])
        self.assertEqual(self.found("x: @birdname"), [("X", "https://x.com/birdname")])
        self.assertEqual(self.found("tg: @channel1"),
                         [("Telegram", "https://t.me/channel1")])


class TestLinkClassifying(unittest.TestCase):
    def content(self, url):
        return tk._is_content_not_account(tk._host_of(url), urlparse(url).path)

    def test_pictures_repos_and_clips_are_not_accounts(self):
        for url in ("https://secure.gravatar.com/avatar/0123abcd?s=96",
                    "https://gravatar.com/avatar/0123abcd",
                    "https://github.com/someone/project",
                    "https://github.com/orgs/someone", "https://github.com//someone/project",
                    "https://www.pornhub.com/view_video.php?viewkey=1",
                    "https://de.pornhub.com/view_video.php?viewkey=1",
                    "https://www.manyvids.com/Video/1/clip"):
            self.assertTrue(self.content(url), url)

    def test_profile_pages_are_accounts(self):
        for url in ("https://gravatar.com/someone", "https://github.com/someone",
                    "https://www.pornhub.com/model/someone",
                    "https://www.manyvids.com/Profile/1/someone/"):
            self.assertFalse(self.content(url), url)

    def test_same_account_is_matched_by_name_not_by_letter_case(self):
        self.assertEqual(tk._dedupe_key("https://www.youtube.com/@CharliDAmelio/"),
                         tk._dedupe_key("https://youtube.com/@charlidamelio"))
        self.assertNotEqual(tk._dedupe_key("https://www.youtube.com/channel/UCabC"),
                            tk._dedupe_key("https://www.youtube.com/channel/UCABc"))
        self.assertNotEqual(tk._dedupe_key("https://tr.ee/AbCd"), tk._dedupe_key("https://tr.ee/abcd"))
        for a, b in (("https://discord.gg/AbC", "https://discord.gg/abc"),
                     ("https://discord.com/invite/AbC", "https://discord.com/invite/abc"),
                     ("https://open.spotify.com/artist/AbC", "https://open.spotify.com/artist/abc"),
                     ("https://open.spotify.com/intl-de/artist/AbC",
                      "https://open.spotify.com/intl-de/artist/abc"),
                     ("https://www.facebook.com/profile.php?id=111",
                      "https://www.facebook.com/profile.php?id=222")):
            self.assertNotEqual(tk._dedupe_key(a), tk._dedupe_key(b), a)
        self.assertEqual(tk._dedupe_key("https://[::1"), "")
        self.assertFalse(self.content("https://github.com/search-tools"))
        self.assertTrue(self.content("https://github.com/search"))

    def test_adult_gate_covers_subdomains_only(self):
        for host in ("onlyfans.com", "onlyfans.com.", "m.onlyfans.com", "de.pornhub.com", "justfor.fans"):
            self.assertTrue(tk._is_adult_host(host), host)
        for host in ("notonlyfans.com", "onlyfans.com.example.org", "github.com", ""):
            self.assertFalse(tk._is_adult_host(host), host)


class TestSameHandleChecks(unittest.TestCase):
    def test_site_words_are_never_checked(self):
        net = _Net()
        self.assertEqual(tk._same_handle_probes("About", net), [])
        self.assertEqual(tk._search_handle_accounts("news", net), [])
        self.assertEqual(net.urls, [])

    def test_api_check_shows_the_profile_page_and_only_a_200_counts(self):
        net = _Net({"https://api.github.com/users/somebody": 200,
                    "https://www.youtube.com/@somebody": 403,
                    "https://rumble.com/user/somebody": 200})
        hits = tk._same_handle_probes("somebody", net)
        # No saved login from the user's machine goes out with a username check.
        self.assertTrue(net.auths and all(a is tk._no_auth for a in net.auths))
        self.assertEqual(sorted(hits), [("GitHub", "https://github.com/somebody"),
                                        ("Rumble", "https://rumble.com/user/somebody")])
        self.assertNotIn("https://github.com/somebody", net.urls)
        # One request per site, plus one made up name for each site that said yes.
        self.assertEqual(len(net.urls), len(tk._PROBE_PLATFORMS) + 2)

    def test_api_check_that_ends_at_another_record_does_not_count(self):
        ask = "https://api.github.com/users/oldname"
        moved = _Net({ask: 200}, final={ask: "https://api.github.com/user/12345"})
        self.assertEqual(tk._same_handle_probes("oldname", moved), [])
        same = _Net({ask: 200}, final={ask: "https://api.github.com/users/OldName/"})
        self.assertEqual(tk._same_handle_probes("oldname", same),
                         [("GitHub", "https://github.com/oldname")])
        # A name made of digits must not pass because a record id happens to equal it.
        ask = "https://api.github.com/users/12345"
        by_id = _Net({ask: 200}, final={ask: "https://api.github.com/user/12345"})
        self.assertEqual(tk._same_handle_probes("12345", by_id), [])
        elsewhere = _Net({ask: 200}, final={ask: "https://example.org/users/12345"})
        self.assertEqual(tk._same_handle_probes("12345", elsewhere), [])
        other_query = _Net({ask: 200}, final={ask: ask + "?id=9"})
        self.assertEqual(tk._same_handle_probes("12345", other_query), [])
        other_path = _Net({ask: 200}, final={ask: "https://api.github.com/orgs/12345"})
        self.assertEqual(tk._same_handle_probes("12345", other_path), [])
        # A reply that does not say where it came from cannot be checked, so it is no match.
        unknown = _Net({ask: 200}, final={ask: None})
        self.assertEqual(tk._same_handle_probes("12345", unknown), [])

    def test_search_skips_content_pages_on_account_hosts(self):
        def page(*urls):
            return _Net(text=" ".join(f'<a href="/l/?uddg={tk.quote(u, safe="")}&rut=1">'
                                      for u in urls), default=200)
        self.assertEqual(tk._search_handle_accounts(
            "avatar", page("https://gravatar.com/avatar/0123abcd")), [])
        self.assertEqual(tk._search_handle_accounts(
            "somebody", page("https://github.com/somebody/some-repo")), [])
        self.assertEqual(tk._search_handle_accounts(
            "somebody", page("https://gravatar.com/somebody", "https://github.com/somebody")),
            [("Gravatar", "https://gravatar.com/somebody"),
             ("GitHub", "https://github.com/somebody")])
        # Real account pages the content rules must not drop.
        self.assertEqual(tk._search_handle_accounts(
            "somebody", page("https://www.youtube.com/somebody")),
            [("YouTube", "https://www.youtube.com/somebody")])
        self.assertEqual(tk._search_handle_accounts(
            "videosbyme", page("https://www.facebook.com/videosbyme")),
            [("Facebook", "https://www.facebook.com/videosbyme")])
        self.assertEqual(tk._search_handle_accounts(
            "watch", page("https://www.youtube.com/watch")), [])
        self.assertEqual(tk._search_handle_accounts(
            "watch_videos", page("https://www.youtube.com/watch_videos?v=1")), [])
        self.assertEqual(tk._search_handle_accounts(
            "some.body", page("https://www.youtube.com/somebody")), [])
        self.assertEqual(tk._search_handle_accounts(
            "somebody", page("https://www.youtube.com/somebody/videos")), [])

    def test_account_key_tells_two_accounts_on_one_site_apart(self):
        key = tk._acct_key
        for a, b in (("https://hub.docker.com/u/alice", "https://hub.docker.com/u/bob"),
                     ("https://www.wattpad.com/user/alice", "https://wattpad.com/user/bob"),
                     ("https://myanimelist.net/profile/alice", "https://myanimelist.net/profile/bob"),
                     ("https://rumble.com/user/alice", "https://rumble.com/user/bob"),
                     ("https://untappd.com/user/alice", "https://untappd.com/user/bob"),
                     ("https://www.last.fm/user/alice", "https://www.last.fm/user/bob"),
                     ("https://youtube.com/channel/UCaaa", "https://youtube.com/channel/UCbbb"),
                     ("https://open.spotify.com/user/alice", "https://open.spotify.com/user/bob"),
                     ("https://bsky.app/profile/alice", "https://bsky.app/profile/bob"),
                     ("https://www.roblox.com/users/111/profile", "https://www.roblox.com/users/222/profile"),
                     ("https://music.apple.com/us/curator/a/1", "https://music.apple.com/us/artist/b/9"),
                     ("https://www.roblox.com/user.aspx?username=alice",
                      "https://www.roblox.com/user.aspx?username=bob"),
                     ("https://facebook.com/profile.php?id=111", "https://www.facebook.com/profile.php?id=222"),
                     ("https://alice.tumblr.com", "https://bob.tumblr.com/"),
                     # Two naming systems on one site, and names that differ by a dot.
                     ("https://youtube.com/user/alice", "https://youtube.com/@alice"),
                     ("https://youtube.com/c/alice", "https://youtube.com/user/alice"),
                     ("https://youtube.com/channel/UCabc", "https://youtube.com/channel/UCAbc"),
                     ("https://youtube.com/@user", "https://youtube.com/@channel"),
                     ("https://youtube.com/@alice", "https://youtube.com/alice"),
                     ("https://github.com/alice/videos", "https://github.com/alice"),
                     ("https://facebook.com/profile.php?username=a&id=111",
                      "https://facebook.com/profile.php?username=a&id=222"),
                     ("https://instagram.com/alice.php", "https://instagram.com/bob.php"),
                     ("https://github.com/al.ice", "https://github.com/alice"),
                     ("https://www.youtube.com/shorts/aaa", "https://www.youtube.com/shorts/bbb"),
                     ("https://www.twitch.tv/videos/111", "https://www.twitch.tv/videos/222"),
                     ("https://www.youtube.com/@alice/join", "https://www.youtube.com/@bob/join"),
                     ("https://m.facebook.com/profile.php?id=111", "https://m.facebook.com/profile.php?id=222"),
                     ("https://web.roblox.com/user.aspx?username=alice",
                      "https://web.roblox.com/user.aspx?username=bob"),
                     ("https://instagram.com/profile.php", "https://instagram.com/user.aspx"),
                     ("https://music.youtube.com/@alice", "https://music.youtube.com/alice"),
                     ("https://open.spotify.com/artist/AbCd", "https://open.spotify.com/artist/abCd"),
                     ("https://discord.com/invite/AbC", "https://discord.com/invite/abc"),
                     ("https://discord.gg/AbC", "https://discord.gg/abc"),
                     ("https://instagram.com/al.ice", "https://instagram.com/alice")):
            self.assertNotEqual(key(a), key(b), a)
            self.assertTrue(key(a)[1] and key(b)[1], a)
        # The same account written a little differently is still one account.
        for a, b in (("https://github.com/Alice/", "https://www.github.com/alice"),
                     ("https://www.youtube.com/@Alice", "https://youtube.com/@alice/"),
                     ("https://reddit.com/u/alice", "https://www.reddit.com/user/Alice"),
                     ("https://alice.tumblr.com", "https://alice.tumblr.com/"),
                     ("https://alice.medium.com", "https://alice.medium.com/"),
                     ("https://www.facebook.com/al.ice", "https://facebook.com/alice"),
                     ("https://www.youtube.com/@alice/posts", "https://youtube.com/@alice"),
                     ("https://www.youtube.com/@alice/podcasts", "https://youtube.com/@alice"),
                     ("https://www.twitch.tv/alice/clips", "https://twitch.tv/alice"),
                     ("https://www.youtube.com/@alice/join", "https://youtube.com/@alice"),
                     ("https://www.youtube.com/channel/UCa/join", "https://youtube.com/channel/UCa"),
                     ("https://www.twitch.tv/alice/home", "https://twitch.tv/alice"),
                     ("https://alice.komi.io/", "https://ALICE.komi.io"),
                     ("https://alice.etsy.com", "https://alice.etsy.com/"),
                     ("https://hub.docker.com/u/alice?tab=repos", "https://hub.docker.com/u/alice"),
                     ("https://www.roblox.com/users/111/profile", "https://www.roblox.com/users/111"),
                     ("https://www.youtube.com/@alice/videos", "https://www.youtube.com/@alice"),
                     ("https://x.com/@Alice", "https://x.com/alice"),
                     ("https://facebook.com/profile.php?id=111&ref=share",
                      "https://facebook.com/profile.php?sk=about&id=111")):
            self.assertEqual(key(a), key(b), a)
            self.assertTrue(key(a)[1], a)
        # A path word is only special on the site that uses it.
        self.assertEqual(key("https://github.com/model"), ("github.com", "model"))
        self.assertEqual(key("https://github.com/u"), ("github.com", "u"))
        # No account named: an empty handle, which callers never match on.
        for url in ("https://hub.docker.com/u/", "https://x.com", "https://tumblr.com",
                    "https://facebook.com/profile.php", "https://open.spotify.com/user",
                    "https://facebook.com/profile.php?ref=share", "https://facebook.com/profile.php?id=",
                    "https://facebook.com/photo.php?fbid=1", "https://facebook.com/watch.php?v=9",
                    "https://www.youtube.com/user", "https://www.youtube.com/channel/",
                    "https://help.tumblr.com", "https://support.bandcamp.com/",
                    "https://open.substack.com", "https://hub.docker.com", "https://music.youtube.com/",
                    "https://medium.com", "https://accounts.google.com",
                    "http://[bad"):
            self.assertEqual(key(url)[1], "", url)

    def test_a_page_packed_with_near_misses_is_checked_quickly(self):
        import time
        cand = [("GitHub", "https://github.com/alice")]
        # Every match names alice, so each one reaches the look back before the colon.
        page = ("a" * 1000 + " " + ".:tiktok.com/@alice " * 60) * 200  # about half a megabyte
        self.addCleanup(setattr, tk, "_fetch_public_html", tk._fetch_public_html)
        tk._fetch_public_html = lambda u, _s: (u, page)
        start = time.monotonic()
        verified, _, _ = tk._verify_same_handle(cand, "alice", anchors=set(), session=_Net())
        self.assertEqual(verified, set())
        self.assertLess(time.monotonic() - start, 10)

    def test_a_link_to_someone_elses_account_on_the_same_site_proves_nothing(self):
        mine = "https://hub.docker.com/u/alice"
        anchors = {tk._acct_key(mine)}
        cand = [("GitHub", "https://github.com/alice")]
        real = tk._fetch_public_html
        self.addCleanup(setattr, tk, "_fetch_public_html", real)

        def page_linking(url):
            return lambda u, _sess: (u, f'<a href="{url}">docker</a>')

        tk._fetch_public_html = page_linking("https://hub.docker.com/u/bob")
        verified, extras, _ = tk._verify_same_handle(cand, "alice", anchors=anchors, session=_Net())
        self.assertEqual((verified, extras), (set(), []))
        tk._fetch_public_html = page_linking(mine)
        verified, _, _ = tk._verify_same_handle(cand, "alice", anchors=anchors, session=_Net())
        self.assertEqual(verified, {"https://github.com/alice"})
        # A link that names no account never confirms, even against a like anchor.
        bare = "https://hub.docker.com/u/"
        tk._fetch_public_html = page_linking(bare)
        verified, _, _ = tk._verify_same_handle(
            cand, "alice", anchors={tk._acct_key(bare)}, session=_Net())
        self.assertEqual(verified, set())
        # A backlink to a TikTok name that only looks alike is not this account.
        tk._fetch_public_html = lambda u, _s: (u, '<a href="https://www.tiktok.com/@al.ice">tt</a>')
        verified, _, _ = tk._verify_same_handle(cand, "alice", anchors=set(), session=_Net())
        self.assertEqual(verified, set())
        for text in ('<a href="https://nottiktok.com/@alice">x</a>',
                     '<a href="https://evil.tiktok.com/@alice">x</a>',
                     '<a href="https://my-tiktok.com/@alice">x</a>',
                     '<a href="https://example.org/tiktok.com/@alice">x</a>',
                     'see example.org/www.tiktok.com/@alice',
                     '<a href="https://example.org//tiktok.com/@alice">x</a>',
                     '<a href="https://example.org/go/https://tiktok.com/@alice">x</a>',
                     '<a href="https://example.org/:tiktok.com/@alice">x</a>',
                     '<a href="https://example.org/foo:tiktok.com/@alice">x</a>',
                     'see example.org/go:https://tiktok.com/@alice',
                     'x.y:tiktok.com/@alice', '<a href="/go:tiktok.com/@alice">x</a>',
                     'go/:tiktok.com/@alice', 'https://intranet/x:tiktok.com/@alice',
                     'https://example.org/' + 'a' * 250 + ':tiktok.com/@alice',
                     'b' * 3000 + ':tiktok.com/@alice',
                     '<a href="https://example.org/?href=https://tiktok.com/@alice">x</a>',
                     '<a href="https://example.org/?next=https://tiktok.com/@alice">x</a>',
                     r'{"url":"https:\/\/example.org\/\/tiktok.com\/@alice"}',
                     r"example.org\u002Ftiktok.com/@alice", r"example.org\/tiktok.com/@alice",
                     '<a href="https://example.org/~tiktok.com/@alice">x</a>',
                     'https://example.org/?u=tiktok.com/@alice&x'):
            tk._fetch_public_html = lambda u, _s, text=text: (u, text)
            verified, _, _ = tk._verify_same_handle(cand, "alice", anchors=set(), session=_Net())
            self.assertEqual(verified, set(), text)
        for text in ('my tiktok is tiktok.com/@Alice.', '<a href="https://www.tiktok.com/@alice">x</a>',
                     '<a href="//m.tiktok.com/@alice?lang=en">x</a>',
                     "tiktok.com/@alice", "(tiktok.com/@alice)", "TikTok:tiktok.com/@alice",
                     "[tiktok.com/@alice]", "{tiktok.com/@alice}",
                     '<a href="//m.tiktok.com/@alice">x</a>', "see https://www.tiktok.com/@alice",
                     "<a href=https://www.tiktok.com/@alice>x</a>",
                     "<a class=l href=//www.tiktok.com/@alice>x</a>",
                     "<a href =https://www.tiktok.com/@alice>x</a>",
                     "TikTok:https://www.tiktok.com/@alice", "My TikTok:tiktok.com/@alice",
                     "IG/TikTok:tiktok.com/@alice",
                     "Me.&#10;TikTok:tiktok.com/@alice", "v2.0&nbsp;TikTok:https://tiktok.com/@alice",
                     "<a href = //www.tiktok.com/@alice>x</a>",
                     "<meta property=x content=https://www.tiktok.com/@alice>",
                     "<a data-url=//www.tiktok.com/@alice>x</a>",
                     r'"bio":"hi\ntiktok.com/@alice"', r"a\r\ntiktok.com/@alice", r"a\ttiktok.com/@alice",
                     r"a\u000atiktok.com/@alice", r"\u003etiktok.com/@alice",
                     r"https:\/\/www.tiktok.com\/@alice", "links | tiktok.com/@alice",
                     "\u2022tiktok.com/@alice", "\u201ctiktok.com/@alice\u201d",
                     "<p>http://tiktok.com/@alice</p>"):
            tk._fetch_public_html = lambda u, _s, text=text: (u, text)
            verified, _, _ = tk._verify_same_handle(cand, "alice", anchors=set(), session=_Net())
            self.assertEqual(verified, {"https://github.com/alice"}, text)
        # Sites with other address shapes: someone else's account never confirms.
        for anchor, linked in (
                ("https://open.spotify.com/user/alice", "https://open.spotify.com/user/bob"),
                ("https://bsky.app/profile/alice", "https://bsky.app/profile/bob"),
                ("https://www.roblox.com/users/111/profile", "https://www.roblox.com/users/222/profile"),
                ("https://music.apple.com/us/curator/a/1", "https://music.apple.com/us/artist/b/9")):
            tk._fetch_public_html = page_linking(linked)
            verified, _, _ = tk._verify_same_handle(
                cand, "alice", anchors={tk._acct_key(anchor)}, session=_Net())
            self.assertEqual(verified, set(), linked)
        # An account that lives on its own subdomain still confirms.
        tk._fetch_public_html = page_linking("https://alice.tumblr.com/")
        verified, _, _ = tk._verify_same_handle(
            cand, "alice", anchors={tk._acct_key("https://alice.tumblr.com")}, session=_Net())
        self.assertEqual(verified, {"https://github.com/alice"})
        # The other naming system on the same site is a different account.
        tk._fetch_public_html = page_linking("https://www.youtube.com/user/alice")
        verified, _, _ = tk._verify_same_handle(
            cand, "alice", anchors={tk._acct_key("https://www.youtube.com/@alice")}, session=_Net())
        self.assertEqual(verified, set())

    def test_no_adult_site_is_ever_probed_by_handle(self):
        for entry in tk._PROBE_PLATFORMS:
            for url in entry[1:]:
                self.assertFalse(tk._is_adult_host(tk._host_of(url)), url)

    def test_id_search_needs_the_whole_id_in_a_result_url(self):
        def page(*urls, code=200):
            return _Net(text=" ".join(f'<a href="/l/?uddg={tk.quote(u, safe="")}&rut=1">'
                                      for u in urls), default=code)
        self.assertFalse(tk._stable_id_indexed(
            934514, page("https://mirror.example/u/934514", code=429)))
        self.assertFalse(tk._stable_id_indexed(934514, page("https://m.tiktok.com/x/934514")))
        self.assertFalse(tk._stable_id_indexed(934514, page("https://mirror.example/s?q=934514")))
        self.assertFalse(tk._stable_id_indexed(934514, page("https://mirror.example/ab934514cd")))
        self.assertTrue(tk._stable_id_indexed(934514, page("https://mirror.example/u/934514")))
        self.assertFalse(tk._stable_id_indexed(934514, page("https://mirror.example/u/19345140")))
        self.assertFalse(tk._stable_id_indexed(934514, page("https://www.tiktok.com/x/934514")))
        self.assertFalse(tk._stable_id_indexed(934514, page("https://mirror.example/home")))
        self.assertFalse(tk._stable_id_indexed(None, page("https://mirror.example/u/934514")))


class TestIdentityAnchor(unittest.TestCase):
    def test_only_accounts_get_a_fingerprint(self):
        self.assertEqual(tk.identity_anchor({"type": "video", "user_id": 5}), [])
        self.assertEqual(tk.identity_anchor(None), [])

    def test_rename_dates_show_only_when_set(self):
        base = {"type": "account", "user_id": 934514, "sec_uid": "MS4w\x1b[31mAB"}
        facts = dict(tk.identity_anchor({**base, "unique_id_modify_time": 0,
                                         "nick_name_modify_time": None}))
        self.assertEqual(facts, {"user ID": "934514", "secUid": "MS4w[31mAB"})
        facts = dict(tk.identity_anchor({**base, "unique_id_modify_time": 1700000000}))
        self.assertIn("2023", facts["@handle last changed"])
        self.assertNotIn("display name changed", facts)

    def test_impossible_dates_and_escape_bytes_are_left_out(self):
        for bad in (True, 10 ** 100, float("inf"), float("nan"), -5, "1700000000"):
            facts = dict(tk.identity_anchor({"type": "account", "user_id": "9\x1b[31m1",
                                             "unique_id_modify_time": bad}))
            self.assertEqual(facts, {"user ID": "9[31m1"}, repr(bad))


class TestResolvePivotsAdultGate(unittest.TestCase):
    """Whole-path check: an adult site only shows when the person linked it."""

    def run_pivots(self, bio, candidates, prove_all=False, extras=()):
        from unittest import mock
        data = {"type": "account", "username": "somebody", "bio": bio}

        def verify(cands, *args, **kwargs):
            # The worst case: every candidate it is handed "proves out".
            return ({u for _, u in cands} if prove_all else set()), list(extras), {}

        with mock.patch.object(tk, "probe_pivots", return_value=[]), \
             mock.patch.object(tk, "expand_link_in_bio", return_value=[]), \
             mock.patch.object(tk, "_same_handle_probes", return_value=[]), \
             mock.patch.object(tk, "_search_handle_accounts", return_value=candidates), \
             mock.patch.object(tk, "_verify_same_handle", side_effect=verify):
            _, shared, web = tk.resolve_pivots(data, session=_Net())
        return [u for _, u in shared], [row[1] for row in web]

    def test_adult_account_is_never_confirmed_from_a_same_handle_match(self):
        cands = [("OnlyFans", "https://onlyfans.com/somebody"),
                 ("Fansly", "https://m.fansly.com/somebody"),
                 ("GitHub", "https://github.com/somebody")]
        shared, web = self.run_pivots("just vibes", cands, prove_all=True)
        self.assertEqual(shared, ["https://github.com/somebody"])
        self.assertEqual(web, [])

    def test_adult_account_listed_on_a_proven_page_is_not_carried_over(self):
        extras = [("PornHub", "https://de.pornhub.com/model/other"),
                  ("YouTube", "https://www.youtube.com/@other")]
        shared, web = self.run_pivots(
            "just vibes", [("GitHub", "https://github.com/somebody")],
            prove_all=True, extras=extras)
        self.assertEqual(shared, ["https://github.com/somebody",
                                  "https://www.youtube.com/@other"])
        self.assertEqual(web, [])

    def test_unproven_same_handle_adult_account_is_dropped(self):
        cands = [("OnlyFans", "https://onlyfans.com/somebody"),
                 ("PornHub", "https://de.pornhub.com/model/somebody"),
                 ("GitHub", "https://github.com/somebody")]
        shared, web = self.run_pivots("just vibes", cands)
        self.assertEqual(shared, [])
        self.assertEqual(web, ["https://github.com/somebody"])

    def test_adult_link_the_owner_pasted_in_the_bio_is_shown(self):
        shared, web = self.run_pivots("mine: https://onlyfans.com/somebody", [])
        self.assertEqual(shared, ["https://onlyfans.com/somebody"])
        self.assertEqual(web, [])


class TestAvatarFinders(unittest.TestCase):
    """Which reverse image searches are offered for which kind of avatar."""

    def finders(self, bits, photographic, flat=False):
        from unittest import mock
        data = {"type": "account", "username": "somebody", "avatar": "https://cdn.example/a.jpg"}
        probed = [("Yandex (reverse image)", "https://yandex.example/", "x"),
                  ("Google Lens", "https://lens.example/", "x")]
        with mock.patch.object(tk, "probe_pivots", return_value=probed), \
             mock.patch.object(tk, "expand_link_in_bio", return_value=[]), \
             mock.patch.object(tk, "_same_handle_probes", return_value=[]), \
             mock.patch.object(tk, "_search_handle_accounts", return_value=[]), \
             mock.patch.object(tk, "_verify_same_handle", return_value=(set(), [], {})), \
             mock.patch.object(tk, "_fetch_image_bytes", return_value=b"img"), \
             mock.patch.object(tk, "_dhash", return_value=bits), \
             mock.patch.object(tk, "_is_flat_image", return_value=flat), \
             mock.patch.object(tk, "_looks_photographic", return_value=photographic):
            found, _, _ = tk.resolve_pivots(data, session=_Net())
        return [label for label, _ in found]

    def test_photo_keeps_both_logo_keeps_lens_blank_keeps_neither(self):
        busy = 0xFFFF
        self.assertEqual(self.finders(busy, True), ["Yandex (reverse image)", "Google Lens"])
        self.assertEqual(self.finders(busy, False), ["Google Lens"])
        self.assertEqual(self.finders(busy, True, flat=True), [])
        # A readable picture with few hash bits (bands, a fade) is not blank.
        self.assertEqual(self.finders(0b111, True), ["Yandex (reverse image)", "Google Lens"])
        self.assertEqual(self.finders(None, False), ["Yandex (reverse image)", "Google Lens"])


class TestNoSavedLoginOnChecks(unittest.TestCase):
    def test_the_two_search_requests_send_no_saved_login(self):
        net = _Net(default=200)
        tk._stable_id_indexed("6812345678901234567", net)
        tk._search_handle_accounts("alice", net)
        self.assertEqual(len(net.urls), 2)
        self.assertEqual(net.auths, [tk._no_auth, tk._no_auth])

    def test_a_search_reply_that_breaks_off_counts_as_no_result(self):
        closed = []

        class Broken(_Resp):
            @property
            def text(self):
                raise OSError("the reply broke off part way")

            def close(self):
                closed.append(True)

        class Sess:
            def get(self, url, **kwargs):
                return Broken(200)

        self.assertFalse(tk._stable_id_indexed("6812345678901234567", Sess()))
        self.assertEqual(closed, [True])

    def test_a_site_that_says_yes_to_every_name_is_left_out(self):
        class Sess:
            def get(self, url, **kwargs):
                real = url in ("https://www.flickr.com/people/alice", "https://pastebin.com/u/alice")
                r = _Resp(200 if real or url.startswith("https://www.flickr.com/people/") else 404)
                r.url = url
                return r

        self.assertEqual(tk._same_handle_probes("alice", Sess()),
                         [("Pastebin", "https://pastebin.com/u/alice")])

    def test_a_yes_is_dropped_when_the_made_up_name_check_gets_no_clear_no(self):
        def sess(control_answer):
            class Sess:
                def get(self, url, **kwargs):
                    if url.startswith("https://pastebin.com/u/") and not url.endswith("/alice"):
                        if control_answer is None:
                            raise OSError("timed out")
                        r = _Resp(control_answer)
                    else:
                        r = _Resp(200 if url == "https://pastebin.com/u/alice" else 404)
                    r.url = url
                    return r
            return Sess()

        hit = [("Pastebin", "https://pastebin.com/u/alice")]
        self.assertEqual(tk._same_handle_probes("alice", sess(404)), hit)
        for unclear in (None, 406, 403, 429, 200):
            self.assertEqual(tk._same_handle_probes("alice", sess(unclear)), [], unclear)

    def chain(self, redirects):
        class Sess:
            def __init__(self):
                self.n = 0

            def get(self, url, **kwargs):
                self.n += 1
                r = _Resp(302 if self.n <= redirects else 200)
                r.url, r.headers = url, {"Location": f"/step{self.n}"}
                return r

        sess = Sess()
        return tk._get_no_saved_login(sess, "https://site.example/a", timeout=1), sess.n

    def test_a_longer_redirect_chain_is_followed_and_an_endless_one_ends(self):
        r, asked = self.chain(6)
        self.assertEqual((r.status_code, asked), (200, 7))
        r, asked = self.chain(10)
        self.assertEqual((r.status_code, asked), (200, 11))
        r, asked = self.chain(1000)                 # far past the limit: gives up, no match
        self.assertEqual((r.status_code, asked), (302, 11))

    def test_a_redirected_check_never_carries_a_saved_login(self):
        import io
        import tempfile
        import requests
        from requests.adapters import BaseAdapter

        seen = []

        class Hop(BaseAdapter):
            def send(self, request, **kwargs):
                seen.append((request.url, request.headers.get("Authorization")))
                resp = requests.Response()
                resp.request, resp.url, resp.raw = request, request.url, io.BytesIO(b"")
                if request.url.endswith("/start"):
                    resp.status_code = 302
                    resp.headers["Location"] = "https://other.example/end"
                else:
                    resp.status_code = 200
                return resp

            def close(self):
                pass

        with tempfile.NamedTemporaryFile("w", suffix=".netrc", delete=False) as f:
            f.write("default login someone password something\n")
        old = os.environ.get("NETRC")
        os.environ["NETRC"] = f.name
        try:
            sess = requests.Session()
            sess.mount("https://", Hop())
            r = tk._get_no_saved_login(sess, "https://first.example/start", timeout=1)
        finally:
            os.unlink(f.name)
            if old is None:
                del os.environ["NETRC"]
            else:
                os.environ["NETRC"] = old
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.url, "https://other.example/end")
        self.assertEqual([u for u, _ in seen],
                         ["https://first.example/start", "https://other.example/end"])
        self.assertEqual([a for _, a in seen], [None, None])


class TestNestedLinkPages(unittest.TestCase):
    def test_two_profiles_named_by_id_on_one_link_page_are_both_kept(self):
        from unittest import mock
        page = ('<a href="https://www.facebook.com/profile.php?id=111">a</a>'
                '<a href="https://www.facebook.com/profile.php?id=222">b</a>')
        with mock.patch.object(tk, "_fetch_public_html", side_effect=lambda u, _s: (u, page)):
            urls = [u for _, u in tk.expand_link_in_bio("https://linktr.ee/alice", session=_Net())]
        self.assertEqual(len([u for u in urls if "profile.php" in u]), 2)

    def test_a_reserved_handle_is_reported_as_not_checked(self):
        self.assertTrue(tk.handle_checks_skipped("About"))
        self.assertFalse(tk.handle_checks_skipped("somebody"))
        self.assertFalse(tk.handle_checks_skipped(""))

    def test_adult_links_count_from_the_first_page_only(self):
        from unittest import mock
        adult = sorted(tk._ADULT_HOSTS)[0]
        pages = {
            "https://linktr.ee/alice": '<a href="https://about.me/alice">a</a>'
                                       f'<a href="https://{adult}/first">b</a>',
            "https://about.me/alice": f'<a href="https://{adult}/second">c</a>'
                                      '<a href="https://github.com/alice">d</a>',
        }
        with mock.patch.object(tk, "_fetch_public_html",
                               side_effect=lambda u, _s: (u, pages.get(u, ""))):
            urls = [u for _, u in tk.expand_link_in_bio("https://linktr.ee/alice", session=_Net())]
        self.assertIn(f"https://{adult}/first", urls)
        self.assertIn("https://github.com/alice", urls)
        self.assertNotIn(f"https://{adult}/second", urls)


@unittest.skipIf(tk._PILImage is None, "Pillow is not installed")
class TestLooksPhotographic(unittest.TestCase):
    def png(self, paint):
        import io
        im = tk._PILImage.new("RGB", (64, 64))
        im.putdata([paint(i) for i in range(64 * 64)])
        buf = io.BytesIO()
        im.save(buf, format="PNG")
        return buf.getvalue()

    def test_flat_image_is_not_a_photo_and_a_varied_one_is(self):
        self.assertIs(tk._looks_photographic(self.png(lambda i: (200, 30, 30))), False)
        self.assertIs(tk._looks_photographic(
            self.png(lambda i: (i % 256, (i * 7) % 256, (i // 16) % 256))), True)
        self.assertIsNone(tk._looks_photographic(b"not an image"))

    def test_only_a_one_colour_image_counts_as_blank(self):
        self.assertIs(tk._is_flat_image(self.png(lambda i: (200, 30, 30))), True)
        # Horizontal bands and a top to bottom fade have detail, though each row is
        # one colour, which is what fooled the old bit count.
        self.assertIs(tk._is_flat_image(
            self.png(lambda i: (255, 255, 255) if (i // 64) % 16 < 8 else (0, 0, 0))), False)
        self.assertIs(tk._is_flat_image(self.png(lambda i: ((i // 64) * 4,) * 3)), False)
        # Red beside a green of the same brightness is two colours, not a blank.
        self.assertIs(tk._is_flat_image(
            self.png(lambda i: (255, 0, 0) if i % 64 < 32 else (0, 130, 0))), False)
        self.assertIsNone(tk._is_flat_image(b"not an image"))


if __name__ == "__main__":
    unittest.main()
