#!/usr/bin/env python3
"""
tiktok_created.py: when was a TikTok account created? (no API key needed)

TikTok's public profile page embeds the account's `createTime` (and a lot of
other profile data) in a JSON blob. We read that directly, so there is no API
key to set up. Works from a username, an @handle, or a profile URL.

Bonus: a TikTok *video* URL/ID decodes to its upload time via the Snowflake
timestamp baked into video IDs (id >> 32). (Note: many *user* IDs are NOT
snowflakes, so we trust the embedded createTime for accounts, not id>>32.)

Usage:
  python3 tiktok_created.py charlidamelio
  python3 tiktok_created.py @nasa https://www.tiktok.com/@zachking
  python3 tiktok_created.py charlidamelio --all      # add OSINT pivots + flags
  python3 tiktok_created.py --file usernames.txt

Part of TokIntel (https://github.com/HackUnderway/TokIntel) by Victor Bancayan /
Hack Underway. This account-lookup addition (no API key needed) was contributed
by @Thyfwx.
"""
import argparse
import concurrent.futures
import contextlib
import html
import io
import ipaddress
import json
import os
import re
import random
import socket
import string
import threading
import time
import unicodedata
try:
    import readline  # noqa: F401  enables ← → line editing + ↑ history in the prompt
except ImportError:
    readline = None  # Windows without pyreadline; basic input still works
from datetime import datetime, UTC
from urllib.parse import quote, unquote, urljoin, urlparse, urlunparse

import requests

try:
    from colorama import Fore, init
    init(autoreset=True)
except Exception:                       # colorama is optional
    class _Nope:
        def __getattr__(self, _): return ""
    Fore = _Nope()

UA = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36")
TIMEOUT = 20
DELAY = 1.5  # be polite between requests

REHYDRATION_RE = re.compile(
    r'id="__UNIVERSAL_DATA_FOR_REHYDRATION__"[^>]*>(.*?)</script>', re.S)


# ------------------------------------------------------------------ helpers
def fmt(ts):
    try:
        return datetime.fromtimestamp(int(ts), UTC).strftime('%Y-%m-%d %H:%M:%S UTC')
    except Exception:
        return None


def human_age(created_unix):
    """Short 'how long ago' label for a unix timestamp: 'today', '5 days ago',
    '3 months ago', '7 years ago'. Returns None if the input isn't usable, so
    callers can simply skip it. Months/years are approximate (30/365 days),
    which is exactly how people read an 'account age' at a glance."""
    if not isinstance(created_unix, (int, float)) or created_unix <= 0:
        return None
    try:
        days = (datetime.now(UTC) - datetime.fromtimestamp(int(created_unix), UTC)).days
    except (ValueError, OverflowError, OSError):
        return None
    if days < 0:
        return None
    if days == 0:
        return "today"
    if days < 31:
        n, unit = days, "day"
    elif days < 365:
        # Cap months at 11 so a 360-364 day account reads "11 months", never
        # "12 months ago" one day before it rolls over to "1 year ago".
        n, unit = min(days // 30, 11), "month"
    else:
        n, unit = days // 365, "year"
    return f"{n} {unit}{'s' if n != 1 else ''} ago"


# ASCII control bytes (0x00-0x1f and 0x7f). Any untrusted profile text
# (nickname, bio, region, the resolved username) is stripped of these before it
# is printed, written to a report, or wrapped in a terminal escape, so a hostile
# account can't smuggle OSC/CSI sequences (e.g. an OSC 52 clipboard write) into
# the investigator's terminal or saved report. The Rich UI escapes markup on top
# of this; the CLI and the report writer rely on it directly.
# Both the 7-bit C0 controls (0x00-0x1F, 0x7F) and the 8-bit C1 range (0x80-0x9F,
# which includes an 8-bit CSI and OSC), so neither form of escape can slip through.
_CTRL_BYTES = {**{i: None for i in range(0x20)}, 0x7f: None,
               **{i: None for i in range(0x80, 0xA0)}}


def _clean(value):
    """Strip control bytes from an untrusted string field (passthrough None / non-str)."""
    return value.translate(_CTRL_BYTES) if isinstance(value, str) else value


def _count(x):
    """Comma-group an integer count for display; '—' for missing, str otherwise."""
    return f"{x:,}" if isinstance(x, int) else ("—" if x in (None, "") else str(x))


def _is_web_url(value):
    """True only for http(s) URLs. These are the only links we ever turn into a
    clickable terminal hyperlink. A hostile profile can put any scheme in its
    bio link (file:, smb:, ssh:, javascript:, a custom app scheme); a one-click
    open of those could leak credentials, reach an internal host, or launch an
    app. Non-web links are still shown in full, just as plain text to copy."""
    return isinstance(value, str) and bool(re.match(r"(?i)^https?://", value))


def classify(value):
    """Return ('video', video_id) | ('user', username) | ('id', number)."""
    v = value.strip()

    vid = re.search(r'/video/(\d+)', v)
    if vid:
        return "video", vid.group(1)

    handle = re.search(r'tiktok\.com/@([\w.\-]+)', v)
    if handle:
        return "user", handle.group(1)

    if v.lstrip('@').replace('.', '').replace('_', '').replace('-', '').isalnum() and not v.isdigit():
        return "user", v.lstrip('@')

    if v.isdigit():
        # A bare number is ambiguous: a video/snowflake ID, or an all-digit
        # username (TikTok allows those). If it's too small to be a real video
        # snowflake, treat it as a username so all-digit handles stay reachable.
        return ("id", v) if decode_snowflake(v) is not None else ("user", v)

    return "user", v.lstrip('@')


# TikTok *video* IDs are snowflakes whose high bits hold the post time in unix
# seconds, so `id >> 32` recovers it. Many *user* IDs are NOT snowflakes: old
# accounts use small sequential ids (e.g. 107955), and some newer ids decode to
# a nonsense ~1970 date. So we only trust a decode that lands in a believable
# window: the musical.ly/TikTok era through today. Anything outside that we
# report as unknown rather than printing a confidently wrong date.
_SNOWFLAKE_MIN_TS = 1_388_534_400   # 2014-01-01 UTC, musical.ly-era floor


def decode_snowflake(num):
    """id >> 32 -> unix seconds, but only when the result is a believable date.
    Returns None for non-snowflake ids (which would otherwise decode to ~1970)."""
    try:
        n = int(num)
    except (TypeError, ValueError):
        return None
    ts = n >> 32
    if _SNOWFLAKE_MIN_TS <= ts <= datetime.now(UTC).timestamp() + 86_400:
        return ts
    return None


# ------------------------------------------------------------------ fetchers
# TikTok usernames are letters / digits / underscore / period, up to 24 chars.
# Anything else means the user pasted a sentence, a wrong URL, or random text;
# refuse early with a clear hint instead of wasting a request and returning
# the cryptic "user not found" code from TikTok.
USERNAME_RE = re.compile(r"^[A-Za-z0-9._]{1,24}$")

def _is_blank_name(name):
    """True if a display name is empty or shows as nothing. Covers whitespace,
    the control / format / separator / unassigned Unicode categories, and the
    invisible glyphs people use for a 'no-name' TikTok profile. That last group
    (Hangul fillers, the Braille blank) are letters or symbols by category, so
    we spot them by their Unicode name instead. The account is still real."""
    if not name:
        return True
    invisible_cats = {"Cc", "Cf", "Cn", "Co", "Cs", "Zs", "Zl", "Zp"}
    for ch in name:
        if ch.isspace() or unicodedata.category(ch) in invisible_cats:
            continue
        nm = unicodedata.name(ch, "")
        if "FILLER" in nm or nm == "BRAILLE PATTERN BLANK":
            continue
        return False
    return True


def _oembed(username, session):
    """Confirm an account exists through TikTok's oEmbed endpoint, which still
    answers for accounts the logged-out profile API refuses to serve (statusCode
    209002, e.g. accounts with audience controls). Returns the parsed JSON for a real
    account, or None for a nonexistent handle or any failure. oEmbed carries
    only the handle and display name, never a creation date."""
    try:
        r = session.get(
            "https://www.tiktok.com/oembed?url=https://www.tiktok.com/@"
            + quote(username, safe=""), timeout=8)
        if r.status_code == 200:
            return r.json()
    except (requests.RequestException, ValueError):
        pass
    return None


def fetch_user(username, session):
    if not USERNAME_RE.match(username):
        return {"error": "That doesn't look like a TikTok username. "
                         "Try just the @handle (e.g. 'nasa') or a "
                         "tiktok.com profile URL."}

    # quote() leaves valid username characters (letters, digits, _ . - ~) as-is
    # but percent-encodes anything unusual, so a crafted target can't alter the
    # request structure. The host and scheme are already a fixed literal prefix.
    url = f"https://www.tiktok.com/@{quote(username, safe='')}"

    # One brief retry on the "TikTok served a stub" case, usually a soft throttle
    # that clears in a couple of seconds. Avoids the user seeing a scary technical
    # error for what is really just "wait a moment."
    m = None
    for attempt in (1, 2):
        try:
            r = session.get(url, timeout=TIMEOUT)
        except requests.RequestException:
            # No internet, DNS failure, connection reset, TLS error, etc. Retry
            # once for a transient blip, then fail with a plain-English message
            # rather than letting a raw HTTPSConnectionPool traceback string
            # reach the user. Every other error path here is already friendly.
            if attempt == 1:
                time.sleep(2.5)
                continue
            return {"error": "Couldn't reach TikTok. Check your internet connection, then try again."}
        m = REHYDRATION_RE.search(r.text)
        if m:
            break
        if attempt == 1:
            time.sleep(2.5)
    if not m:
        return {"error": "TikTok throttled this lookup. Wait a moment, then try again."}
    try:
        scope = json.loads(m.group(1)).get("__DEFAULT_SCOPE__", {})
    except ValueError:
        return {"error": "json_parse_failed"}

    detail = scope.get("webapp.user-detail")
    if not detail:
        return {"error": "user-detail missing, profile not returned (blocked, or no such page)"}

    status = detail.get("statusCode")
    info = detail.get("userInfo", {})
    user = info.get("user", {})
    # statsV2 carries correct string counts; the legacy `stats` object stores
    # 32-bit ints that overflow (negative likes) for accounts past ~2.1B, so
    # prefer statsV2 and fall back to stats only if it's absent.
    stats = info.get("statsV2") or info.get("stats") or {}
    if not user:
        # 10221 is the only code that means the handle simply doesn't exist.
        # Any other code means TikTok recognizes the handle but won't serve its
        # profile to a logged-out request. We can NOT tell why from the outside
        # and it usually is not a ban or deletion, so we don't guess: say that
        # plainly, point at the real profile, and keep the raw code (in the data,
        # not on screen) for diagnosis.
        if status == 10221:
            return {"error": "TikTok has no account with that username. "
                             "Check the spelling, or it may have been deleted."}
        # The logged-out profile API returned no user, almost always because the
        # account has audience controls on (TikTok's "18 and older" setting gives
        # exactly this 209002 wall). Don't guess: confirm through oEmbed, which
        # still answers for these accounts. If it's real, say so and explain how
        # to read it (a logged-in session, or the owner turning the setting off),
        # instead of calling a real account an error.
        oe = _oembed(username, session)
        if oe:
            name = oe.get("author_name") or ""
            hidden = _is_blank_name(name)
            return {
                "type": "limited",
                "username": _clean(username),
                "name_hidden": hidden,
                "nickname": None if hidden else _clean(name),
                "tiktok_status": status,
                "session_active": _session_configured(),
            }
        return {"error": "TikTok wouldn't return this profile to a logged-out "
                         "lookup, and oEmbed couldn't confirm the account either. "
                         "It may be temporarily unavailable. Open it on tiktok.com "
                         "to check.",
                "state": "unavailable",
                "tiktok_status": status}

    def as_int(v):
        try:
            return int(v)
        except (TypeError, ValueError):
            return v

    ct = user.get("createTime")
    uid = user.get("id")
    id_est = decode_snowflake(uid) if uid and str(uid).isdigit() else None

    # Extra fields that power OSINT pivots and integrity heuristics.
    raw_bio_link = user.get("bioLink")
    bio_link = raw_bio_link.get("link") if isinstance(raw_bio_link, dict) else (
        raw_bio_link if isinstance(raw_bio_link, str) else None)
    # Strip control bytes BEFORE the scheme check below. Otherwise a value like
    # "\tfile:///etc/passwd" hides its scheme (the regex wants a leading letter),
    # gets https:// prepended, and ends up a mangled but clickable link that also
    # dodges the risky-scheme flag. Cleaning first keeps "file:" visible as "file:".
    bio_link = _clean(bio_link)
    # TikTok stores some bio links without a scheme (e.g. "linktr.ee/tiktok"),
    # which then isn't clickable. Add https:// only when there's truly no scheme,
    # so we don't mangle "mailto:"/"tel:" or protocol-relative "//host".
    if bio_link:
        if bio_link.startswith("//"):
            bio_link = "https:" + bio_link
        elif not re.match(r"(?i)^[a-z][a-z0-9+.\-]*:", bio_link):
            bio_link = "https://" + bio_link

    return {
        "type": "account",
        "username": _clean(user.get("uniqueId") or username),
        "nickname": _clean(user.get("nickname")),
        "account_created": fmt(ct) if ct else None,
        "account_created_unix": ct,
        "created_estimate_from_id": fmt(id_est) if id_est else None,
        "user_id": uid,
        "sec_uid": user.get("secUid"),
        "verified": user.get("verified"),
        "private": user.get("privateAccount"),
        "bio": _clean(user.get("signature")),
        "bio_link": bio_link,  # already control-byte-stripped above, before the scheme check
        "region": _clean(user.get("region")),
        "avatar": user.get("avatarLarger") or user.get("avatarMedium") or user.get("avatarThumb"),
        "unique_id_modify_time": user.get("uniqueIdModifyTime"),
        "nick_name_modify_time": user.get("nickNameModifyTime"),
        "is_organization": user.get("isOrganization"),
        "tt_seller": user.get("ttSeller"),
        "followers": as_int(stats.get("followerCount")),
        "following": as_int(stats.get("followingCount")),
        "likes": as_int(stats.get("heartCount")),
        "videos": as_int(stats.get("videoCount")),
    }


def decode_video(video_id):
    ts = decode_snowflake(video_id)
    return {
        "type": "video",
        "video_id": video_id,
        "uploaded": fmt(ts) if ts else None,
        "note": ("This is when the video was posted. TikTok bakes the upload "
                 "time into the video ID itself, so no fetch was needed. For "
                 "the account's creation date, type the @username."),
    }


def decode_id(num):
    ts = decode_snowflake(num)
    return {
        "type": "raw_id",
        "id": num,
        "decoded": fmt(ts) if ts else None,
        "note": ("Read straight from the ID number. TikTok bakes the post "
                 "time into video IDs. For an account's creation date, type "
                 "its @username instead (user IDs are too small to hold a "
                 "timestamp)."),
    }


# ----------------------------------------------------------- OSINT extras
def osint_pivots(data):
    """Return an ordered list of (label, url) pivots for an account result.
    URLs only, no fetches happen here: the account's own bio link, a web search
    of the handle, reverse image searches of the avatar (Google Lens, Yandex,
    TinEye), and its Wayback history.

    There are deliberately no same-handle probes (a GitHub or Snapchat with the
    same username, etc.). A username existing on another site does not mean it is
    the same person, so showing it would be a guess dressed up as a finding. The
    only cross-platform accounts we surface are the real ones the profile links
    to itself, expanded from its own link-in-bio page (see expand_link_in_bio)."""
    pivots = []
    if not isinstance(data, dict) or data.get("type") != "account":
        return pivots

    username = data.get("username")
    avatar = data.get("avatar")
    bio_link = data.get("bio_link")
    # Encode the handle: it comes from TikTok's (attacker-controllable) profile
    # JSON, so a crafted value shouldn't be able to bend the path or produce a
    # misleading link.
    u = quote(username, safe="") if username else None

    if bio_link:
        pivots.append(("Bio link", bio_link))
    if username:
        # A web search for the exact handle: surfaces real mentions and linked
        # accounts across the web, for you to judge, not a claim of identity.
        pivots.append(("Google search", f"https://www.google.com/search?q=%22{u}%22"))
    if avatar:
        # Reverse image search of the avatar, to find the actual person. Yandex is by
        # far the best at matching a real face across the web, so it leads; Google
        # Lens is the general fallback. TinEye is dropped: it only finds exact copies
        # of the same image file, which is noise here, not the person.
        avq = quote(avatar, safe="")
        pivots.append(("Yandex (reverse image)", f"https://yandex.com/images/search?rpt=imageview&url={avq}"))
        pivots.append(("Google Lens", f"https://lens.google.com/uploadbyurl?url={avq}"))
    if username:
        # Shown only when a snapshot actually exists (verified in probe_pivots).
        pivots.append(("Wayback", f"https://web.archive.org/web/*/tiktok.com/@{u}"))
    uid = data.get("user_id")
    if uid and str(uid).isascii() and str(uid).isdigit():
        # The account's immutable numeric id. A @handle is cosmetic and can be
        # changed; this id never does. Searching it pivots to references that
        # survive a rename (some analytics mirrors key profiles by it). A search
        # you run yourself, not an auto-result, so it lives with the finders.
        pivots.append(("ID search", f"https://www.google.com/search?q=tiktok+{quote(str(uid), safe='')}"))

    return pivots


def identity_anchor(data):
    """The account's permanent fingerprint and rename history, read straight from
    the profile JSON. TikTok's numeric user id and secUid never change, even when
    the owner renames the @handle or the display name, so they anchor an account
    across a rebrand, the one move that otherwise sheds a trail. Returns a list of
    (label, value) facts, or [] for a non-account. uniqueIdModifyTime /
    nickNameModifyTime are 0 when the name was never changed, a real timestamp when
    it was, so a value greater than 0 is a certain 'this was renamed' signal."""
    if not isinstance(data, dict) or data.get("type") != "account":
        return []
    facts = []
    uid = data.get("user_id")
    sec = _clean(str(data.get("sec_uid"))) if data.get("sec_uid") else None
    if uid:
        facts.append(("user ID", _clean(str(uid))))
    if sec:
        facts.append(("secUid", sec))

    def when(x):
        # A real timestamp only: not True/False, and one the calendar can show.
        if isinstance(x, bool) or not isinstance(x, (int, float)) or not x > 0:
            return None
        date, age = fmt(x), human_age(x)
        return f"{date}  ·  {age}" if date and age else None

    handle_changed = when(data.get("unique_id_modify_time"))
    if handle_changed:
        facts.append(("@handle last changed", handle_changed))
    name_changed = when(data.get("nick_name_modify_time"))
    if name_changed:
        facts.append(("display name changed", name_changed))
    return facts


# Only the account's own bio link is a "their link". Everything else osint_pivots
# emits is a tool you run yourself to verify identity (search, reverse image) or
# the account's own history (Wayback).
_THEIR_LINKS = {"Bio link"}


# Pivots worth a network check before showing. Wayback: verified through the
# availability API. ID search: shown only when the immutable numeric id is actually
# indexed somewhere, so it isn't offered as a dead-end search. Nothing else is
# probed, because a username merely resolving on another site is not evidence it is
# the same person.
_PROBE_LABELS = {"Wayback", "ID search"}


def _stable_id_indexed(uid, session=None):
    """True if the immutable numeric user id is publicly indexed somewhere - a page
    that actually carries the id in its URL (e.g. an analytics mirror's per-account
    page), the signal that searching the id will surface references instead of
    nothing. Keyless DuckDuckGo search; on a throttle or error it returns False, so a
    dead-end search is hidden, never shown on a guess. The result URLs are only
    string-checked, never fetched, so no SSRF."""
    if not uid:
        return False
    uid = str(uid)
    sess = session or new_session()
    try:
        r = _get_no_saved_login(sess, "https://html.duckduckgo.com/html/", 10,
                                params={"q": f"tiktok {uid}"}, headers={"User-Agent": UA})
        try:
            code, body = r.status_code, (r.text if r.status_code == 200 else "")
        finally:
            r.close()
    except Exception:                        # includes a reply that breaks off part way
        return False
    if code != 200:                          # a throttle or error page proves nothing
        return False
    for raw in re.findall(r"uddg=([^&\"']+)", body):
        url = unquote(raw)
        host = _host_of(url)
        # A page that genuinely indexes THIS account carries the numeric id in its
        # own URL. A mirror's generic landing page (which merely ranked for the
        # query) does not, so requiring the id in the url rules out those false hits.
        # The id must stand alone in the page's path, not sit inside a longer number
        # or word, and not merely echo the search in a query string.
        try:
            path = urlparse(url).path or ""
        except ValueError:                   # a malformed result URL
            continue
        if (host and host != "tiktok.com" and not host.endswith(".tiktok.com")
                and re.search(rf"(?<![A-Za-z0-9]){re.escape(uid)}(?![A-Za-z0-9])", path)):
            return True
    return False


# ----------------------------------------------------- link-in-bio expansion
# Pages whose whole purpose is to list a person's own accounts. We only ever
# fetch these known hosts, never an arbitrary bio link, so a hostile profile
# can't steer the fetch at some other target. The links found on such a page
# were put there by the owner, so they are real, not a same-name guess.
_LINK_IN_BIO_HOSTS = {
    "linktr.ee", "tr.ee", "linktree.com", "beacons.ai", "beacons.page", "allmylinks.com",
    "bio.link", "solo.to", "lnk.bio", "linkin.bio", "komi.io", "hoo.be",
    "snipfeed.co", "tap.bio", "milkshake.app", "shor.by", "stan.store",
    "carrd.co", "campsite.bio", "many.link", "pillar.io", "withkoji.com", "msha.ke",
    "linkpop.com", "lit.link", "flow.page", "about.me",
}

# (The old host-noise list is gone: the reputable-platform allowlist in
# _extract_destination_links now drops everything that isn't a known account.)

# Known, reputable platforms a creator actually has accounts on. Only links whose
# host is in here are ever surfaced as "their accounts", so a hostile profile's
# page can never get the tool to present a random, shortened, or malware domain.
_HOST_LABEL = {
    "instagram.com": "Instagram", "youtube.com": "YouTube", "youtu.be": "YouTube",
    "twitter.com": "X", "x.com": "X", "github.com": "GitHub", "twitch.tv": "Twitch",
    "tiktok.com": "TikTok", "snapchat.com": "Snapchat", "facebook.com": "Facebook",
    "open.spotify.com": "Spotify", "spotify.com": "Spotify", "soundcloud.com": "SoundCloud",
    "music.apple.com": "Apple Music", "bandcamp.com": "Bandcamp",
    "patreon.com": "Patreon", "discord.gg": "Discord", "discord.com": "Discord",
    "onlyfans.com": "OnlyFans", "cameo.com": "Cameo",
    "cash.app": "Cash App", "venmo.com": "Venmo", "paypal.com": "PayPal",
    "ko-fi.com": "Ko-fi", "buymeacoffee.com": "Buy Me a Coffee", "gofundme.com": "GoFundMe",
    "pinterest.com": "Pinterest", "reddit.com": "Reddit", "threads.net": "Threads",
    "bsky.app": "Bluesky", "tumblr.com": "Tumblr", "vsco.co": "VSCO",
    "t.me": "Telegram", "telegram.me": "Telegram", "flickr.com": "Flickr",
    "behance.net": "Behance", "dribbble.com": "Dribbble", "medium.com": "Medium",
    "depop.com": "Depop", "etsy.com": "Etsy", "poshmark.com": "Poshmark",
    "linkedin.com": "LinkedIn", "kick.com": "Kick", "substack.com": "Substack",
    "roblox.com": "Roblox", "last.fm": "Last.fm", "chess.com": "Chess.com",
    "pastebin.com": "Pastebin",
    "gitlab.com": "GitLab", "keybase.io": "Keybase", "wattpad.com": "Wattpad",
    "producthunt.com": "Product Hunt", "docker.com": "Docker Hub",
    "myanimelist.net": "MyAnimeList", "goodreads.com": "Goodreads",
    "fiverr.com": "Fiverr", "gravatar.com": "Gravatar", "slides.com": "Slides",
    "mastodon.social": "Mastodon", "rumble.com": "Rumble", "untappd.com": "Untappd",
    # Creator-monetization / adult platforms. Surfaced ONLY when the person links
    # them themselves (bio, link-in-bio), never guessed from a matching handle -
    # people use different names on these, and a wrong guess would falsely tie an
    # innocent person to an adult account.
    "fansly.com": "Fansly", "manyvids.com": "ManyVids", "fanvue.com": "Fanvue",
    "chaturbate.com": "Chaturbate", "pornhub.com": "PornHub", "clips4sale.com": "Clips4Sale",
    "loyalfans.com": "LoyalFans", "justfor.fans": "JustForFans",
}

# A subset of the platforms above that must NEVER be surfaced from a same-handle
# web search or existence probe, only from a link the person placed themselves. A
# matching handle on one of these is not evidence the same person owns it, and a
# false association here is uniquely harmful.
_ADULT_HOSTS = {
    "onlyfans.com", "fansly.com", "manyvids.com", "fanvue.com", "chaturbate.com",
    "pornhub.com", "clips4sale.com", "loyalfans.com", "justfor.fans",
}


def _is_adult_host(host):
    """True for one of _ADULT_HOSTS or a subdomain of one (de.pornhub.com,
    m.onlyfans.com), so a regional or mobile host can't slip past the gate."""
    host = (host or "").rstrip(".")              # "onlyfans.com." is the same host
    return any(host == h or host.endswith("." + h) for h in _ADULT_HOSTS)


def _host_of(url):
    """Bare registrable-ish host for a URL, lowercased, no leading www."""
    try:
        host = (urlparse(url).hostname or "").lower()
    except Exception:
        return ""
    return host[4:] if host.startswith("www.") else host


def _dedupe_key(url):
    """Key for spotting the same account listed twice. Handles are matched without
    regard to case (/CharliDAmelio and /charlidamelio are one account), except an
    opaque id such as YouTube's /channel/UC..., a Spotify artist id, a Discord invite
    code or a tr.ee short link, where case tells two apart."""
    host = _host_of(url)
    try:
        path = (urlparse(url).path or "").rstrip("/")
    except ValueError:                       # a malformed URL still gets a key
        path = ""
    opaque = (host in ("tr.ee", "discord.gg")
              or re.search(r"/(channel|invite|artist)/", path.lower()))
    key = host + (path if opaque else path.lower())
    who = _acct_key(url)[1]
    if "?" in who:                           # profile.php?id=..., user.aspx?username=...
        key += who[who.index("?"):]
    return key


def _label_for_link(url):
    """A friendly platform name for a destination URL, else its bare host."""
    host = _host_of(url)
    for h, name in _HOST_LABEL.items():
        if host == h or host.endswith("." + h):
            return name
    # The host comes from a page the looked-up account controls, so strip control
    # bytes before it is ever shown as a label.
    return _clean(host) or "link"


def _safe_resolve(hostname):
    """Resolve a host and return one validated public IP for it, or None if it does
    not resolve or any of its addresses is private, loopback, link-local (incl. the
    cloud metadata 169.254.169.254), reserved, multicast, or unspecified.

    Returning the vetted IP lets the caller connect to exactly that address. That
    closes the DNS-rebinding window: without it, the host is resolved once here and
    then a second, independent time by requests at connect, and an attacker who
    controls DNS with a low TTL could answer the first lookup with a public IP and
    the second with an internal one."""
    if not hostname:
        return None
    try:
        infos = socket.getaddrinfo(hostname, 443, proto=socket.IPPROTO_TCP)
    except Exception:
        return None
    chosen = None
    for info in infos:
        ip = info[4][0]
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return None
        if (not addr.is_global or addr.is_reserved or addr.is_multicast
                or getattr(addr, "is_site_local", False)
                or getattr(addr, "sixtofour", None)):   # 6to4 can wrap an internal IPv4
            # is_global rejects the common non-routable classes in one check:
            # private (RFC1918), loopback, link-local (incl. the 169.254.169.254
            # cloud-metadata address), carrier-grade NAT / shared 100.64.0.0/10
            # (which also holds some cloud metadata addresses), and unspecified.
            # is_reserved, is_multicast, and is_site_local are OR'd back in because
            # Python still marks all three is_global: multicast (class-D / ff00::/8),
            # IETF-reserved blocks like the NAT64 well-known prefix 64:ff9b::/96
            # (which can embed an internal IPv4 address), and deprecated IPv6
            # site-local fec0::/10. is_site_local is IPv6-only, so getattr-guard it.
            # Only a globally routable public unicast address is ever fetched.
            return None
        if chosen is None:
            chosen = ip
    return chosen


def _no_auth(request):
    """Passed as `auth=` on fetches of a link from a looked-up profile. Without an
    explicit auth, the HTTP library would look the host up in the user's ~/.netrc
    and send a matching (or `default`) login to a host the profile chose."""
    return request


def _ascii_host_url(url):
    """Rewrite an https URL so its host is plain ASCII, returning (url, host), or
    (None, None) if it isn't https or the host can't be encoded.

    An internationalized (IDN) host is resolved by the HTTP stack in its punycode
    form, not the Unicode form in the link. Converting it once, here, means the
    address check, the DNS pin, and the request all use the very same name, so the
    pin can't be sidestepped by a host that is spelled two ways. Any userinfo in
    the link is dropped, and the fetchers pass `auth=_no_auth`, so no credentials
    are ever sent to a fetched host."""
    try:
        p = urlparse(url)
        host = p.hostname
        if p.scheme.lower() != "https" or not host:
            return None, None
        # A bracketed host, or one with a colon, has to be an IPv6 literal.
        if ":" in host or "[" in p.netloc.rpartition("@")[2]:
            # Must be a real address, with no zone id (a public one has none).
            if "%" in host or ipaddress.ip_address(host).version != 6:
                return None, None
            netloc = f"[{host}]"
        else:
            if not host.isascii():
                try:
                    import idna
                    host = idna.encode(host, uts46=True).decode("ascii")
                except ImportError:
                    host = host.encode("idna").decode("ascii")
            host = host.lower()
            # Plain hostname characters only. URL parsers disagree about where a
            # host ends when it holds anything else (a backslash, for one), and
            # the name that is checked must be the name that is connected to.
            if not re.fullmatch(r"[a-z0-9._-]+", host) or not host.strip("."):
                return None, None
            netloc = host
        if p.port is not None:
            netloc += f":{p.port}"
        return urlunparse(p._replace(netloc=netloc)), host
    except Exception:
        return None, None


_DNS_PIN_LOCK = threading.Lock()


@contextlib.contextmanager
def _pinned_dns(hostname, ip):
    """Force every resolution of `hostname` to the one pre-validated public `ip` for
    the duration of one request, so a rebinding attacker can't swap in an internal
    address between the check and requests' connect.

    The pin works by swapping the process-global `socket.getaddrinfo`, so two of
    these running at once would clobber each other's pin (reopening the rebinding
    window) and could even leave the global corrupted. The pivot probes fetch
    candidates from a thread pool, so the lock serializes the pinned region: only
    one pin is ever live, and the real resolver captured under the lock is never a
    half-restored one. Correctness over a little parallelism on the fetches."""
    with _DNS_PIN_LOCK:
        real = socket.getaddrinfo

        target = hostname.lower().rstrip(".")

        def pinned(host, *args, **kwargs):
            # Pin only the one host we just vetted. Any other lookup made inside
            # this window (a configured proxy, for example) resolves normally, so
            # it can never be pointed at the fetched host's address. Callers pass
            # the ASCII form from _ascii_host_url, which is the exact name the
            # HTTP stack resolves, so an internationalized (IDN) host matches here
            # too; compare case-insensitively and ignore a trailing dot.
            try:
                name = (bytes(host).decode("ascii")
                        if isinstance(host, (bytes, bytearray, memoryview)) else host)
            except UnicodeDecodeError:
                name = None
            same = (bool(target) and isinstance(name, str)
                    and name.lower().rstrip(".") == target)
            return real(ip if same else host, *args, **kwargs)

        socket.getaddrinfo = pinned
        try:
            yield
        finally:
            socket.getaddrinfo = real


def _allow_listed_host(host):
    """The matching aggregator base host for `host`, or None."""
    return next((h for h in _LINK_IN_BIO_HOSTS
                 if host == h or host.endswith("." + h)), None)


def _is_account_host(host):
    """True if the host is a recognized social / content account platform."""
    return any(host == h or host.endswith("." + h) for h in _HOST_LABEL)


def _is_content_not_account(host, path):
    """True for links that are a single piece of CONTENT (a video, playlist, track,
    album) rather than an account/profile, so they aren't listed as 'their YouTube'
    when they're really just a video they linked. Keeps account discovery to actual
    accounts."""
    p = re.sub(r"^/+", "/", (path or "").lower())   # "//a/b" is the same path as "/a/b"
    host = (host or "").rstrip(".")
    if host == "youtu.be":
        return True                                      # always a single video
    if host == "youtube.com":
        return not re.match(r"^/(@|channel/|c/|user/)", p)   # only channels are accounts
    if host in ("spotify.com", "open.spotify.com"):
        return bool(re.match(r"^/(track|album|playlist|episode)/", p))
    if host == "instagram.com":
        return bool(re.match(r"^/(p|reel|reels|tv|stories)/", p))   # a post/reel, not the profile
    if host == "tiktok.com":
        return "/video/" in p                            # a single TikTok, not the profile
    if host in ("x.com", "twitter.com"):
        return "/status/" in p                           # a tweet, not the account
    if host == "facebook.com":
        return bool(re.search(r"/(posts|photos|videos|permalink)(/|\.php|$)|/story\.php", p))
    if host == "reddit.com":
        return "/comments/" in p                         # a thread, not the user
    if host == "github.com":
        # github.com/<user> is a profile; github.com/<user>/<repo> is a repo, not an
        # account (and /orgs, /sponsors, etc. are site chrome).
        return bool(re.match(r"^/[^/]+/.+", p) or re.match(r"^/(orgs|sponsors|topics|search)(?:/|$)", p))
    if host == "pornhub.com" or host.endswith(".pornhub.com"):
        return not re.match(r"^/(model|pornstar|users)/", p)   # only creator pages are accounts
    if host == "manyvids.com" or host.endswith(".manyvids.com"):
        return not re.match(r"^/profile/", p)            # a clip page, not the profile
    if host == "gravatar.com" or host.endswith(".gravatar.com"):
        # gravatar.com/<name> is a profile; /avatar/<hash> is just a picture a site
        # embeds (and the hash is derived from somebody's email address).
        return bool(re.match(r"^/+(avatar|userimage)/", p))
    return False


def _extract_destination_links(page, self_host):
    """Pull outbound links out of a page's HTML. Reads URL values from the page's
    embedded JSON first (where Linktree, Beacons, and friends keep the link list),
    then falls back to anchor hrefs.

    Only links to a recognized, reputable platform (see _HOST_LABEL) or to another
    link-in-bio page are ever kept. This is the safety floor: a hostile profile's
    page can list anything, including malware, shorteners, scam shops, or affiliate
    junk, and none of it is surfaced as "their account". Skips the page's own host,
    known asset/tracker hosts, and asset files, dedupes by host+path, and caps."""
    found, seen = [], set()

    def add(raw):
        if not isinstance(raw, str):
            return
        # Undo the escapes these URLs carry inside embedded page data
        # (& -> &, & -> &, \/ -> /), so the link is the real one you'd copy.
        url = re.sub(r"\\u([0-9a-fA-F]{4})", lambda m: chr(int(m.group(1), 16)), raw.strip())
        url = html.unescape(url.replace("\\/", "/"))
        if not re.match(r"(?i)^https://", url):
            return
        host = _host_of(url)
        if not host or host == self_host or host.endswith("." + self_host):
            return
        # The allowlist: a known platform, or a link-in-bio page (followed, not shown).
        if not (_is_account_host(host) or _allow_listed_host(host)):
            return
        if _is_content_not_account(host, urlparse(url).path):   # a video/track, not an account
            return
        if re.search(r"\.(?:css|js|png|jpe?g|svg|webp|gif|ico|woff2?|ttf|mp4|json|xml)(?:\?|#|$)", url, re.I):
            return
        key = _dedupe_key(url)
        if key in seen:
            return
        seen.add(key)
        found.append(url)

    for m in re.finditer(r'"(?:url|originalUrl|href|link|destination)"\s*:\s*"(https:\\?/\\?/[^"]+)"', page):
        add(m.group(1))
    if not found:
        for m in re.finditer(r'href=["\'](https://[^"\']+)["\']', page):
            add(m.group(1))
    return found[:15]


def _fetch_public_html(url, session):
    """SSRF-safe GET of an https page. Follows up to two redirects, re-validating
    each hop: https only, and the host must resolve to a public IP, never private,
    loopback, link-local, or the cloud metadata address. The body is size-capped
    and only text/html is read. Returns (final_url, html) or (None, None)."""
    cur = url
    for _ in range(3):
        cur, host = _ascii_host_url(cur)
        ip = _safe_resolve(host) if host else None
        if not ip:
            return None, None
        try:
            # Connect to the exact IP we just vetted, never a re-resolved one.
            with _pinned_dns(host, ip):
                r = session.get(cur, timeout=6, allow_redirects=False, stream=True,
                                headers={"Accept": "text/html"}, auth=_no_auth)
                if r.status_code in (301, 302, 303, 307, 308):
                    loc = r.headers.get("Location", "")
                    r.close()
                    cur = urljoin(cur, loc)
                    continue
                if r.status_code != 200 or "html" not in r.headers.get("Content-Type", "").lower():
                    r.close()
                    return None, None
                chunks, total = [], 0
                for chunk in r.iter_content(8192):
                    chunks.append(chunk)
                    total += len(chunk)
                    if total > 512_000:          # cap the body at ~500 KB
                        break
                r.close()
                return cur, b"".join(chunks).decode("utf-8", "replace")
        except Exception:
            return None, None
    return None, None


def expand_link_in_bio(bio_link, session=None):
    """Follow the link in someone's bio and return the real accounts it leads to,
    as (label, url). Honest by construction: every account comes from a page the
    owner themselves linked, never from guessing a username elsewhere.

    A link-in-bio page (Linktree, hoo.be, Beacons, ...) is read in full, every
    account the owner listed. Any other site they linked (a personal site, a music
    smart-link, ...) is read too, but only its links to recognized account
    platforms are kept, so an ordinary site's nav and press links aren't mistaken
    for accounts; and if it points at the owner's own link-in-bio page, that is
    opened one more hop. An adult site link is kept only from the first page: a
    page further along may not be the owner's, and that is too thin for such a link. A direct profile on a big platform (a YouTube or Instagram
    bio link) is never scraped for "their other accounts", because such a page's
    links are the platform's own chrome, not the person's; it just stands as the
    one account they linked. Pages that hide links behind JavaScript yield nothing,
    never junk.

    Safe by construction: only https, every hop's host must resolve to a public IP,
    at most a few small pages are read, and nothing is ever auto-opened."""
    if not _is_web_url(bio_link):
        return []
    sess = session or new_session()
    out, seen_acct, fetched = [], set(), set()

    def harvest(url, hops):
        if hops > 2 or len(fetched) >= 4 or url in fetched:
            return
        host = _host_of(url)
        is_agg = bool(_allow_listed_host(host))
        # Never scrape a big-platform profile page; its links are platform chrome.
        if not is_agg and _is_account_host(host):
            return
        fetched.add(url)
        final, page = _fetch_public_html(url, sess)
        if not page:
            return
        for dest in _extract_destination_links(page, _host_of(final or url)):
            dhost = _host_of(dest)
            if _allow_listed_host(dhost) and hops < 2:
                harvest(dest, hops + 1)          # follow a nested link-in-bio page
                continue
            if hops >= 1 and _is_adult_host(dhost):
                continue                         # adult links count from the first page only
            key = _dedupe_key(dest)
            if key not in seen_acct:
                seen_acct.add(key)
                out.append((_label_for_link(dest), dest))

    try:
        harvest(bio_link, 0)
    except Exception:
        pass
    return out[:12]


# Handles a profile spells out in its bio text under a platform label, e.g.
# "IG: @me", "snap: you". A separator (: or @) after the label is required, so
# ordinary prose ("a big ...") doesn't trip it. A bare @mention is deliberately
# not matched: on TikTok it points back at another TikTok user, not proof of an
# account elsewhere.
_BIO_LABEL_PATTERNS = [
    (re.compile(r'(?:^|[\s|·•,/\-])(?:instagram|insta|ig)\s*[:@]+\s*@?([a-zA-Z0-9._]{2,30})', re.I),
     "Instagram", "https://instagram.com/{}"),
    (re.compile(r'(?:^|[\s|·•,/\-])(?:snapchat|snap)\s*[:@]+\s*@?([a-zA-Z0-9._\-]{2,30})', re.I),
     "Snapchat", "https://www.snapchat.com/add/{}"),
    (re.compile(r'(?:^|[\s|·•,/\-])(?:youtube|yt)\s*[:@]+\s*@?([a-zA-Z0-9._\-]{2,30})', re.I),
     "YouTube", "https://www.youtube.com/@{}"),
    (re.compile(r'(?:^|[\s|·•,/\-])twitch\s*[:@]+\s*@?([a-zA-Z0-9_]{2,25})', re.I),
     "Twitch", "https://www.twitch.tv/{}"),
    (re.compile(r'(?:^|[\s|·•,/\-])twitter\s*[:@]+\s*@?([a-zA-Z0-9_]{2,15})', re.I),
     "X", "https://x.com/{}"),
    # 'x: @handle' is common now, but a bare 'x' is too ambiguous, so require the @.
    (re.compile(r'(?:^|[\s|·•,/\-])x\s*[:@]\s*@([a-zA-Z0-9_]{2,15})', re.I),
     "X", "https://x.com/{}"),
    (re.compile(r'(?:^|[\s|·•,/\-])(?:telegram|tg)\s*[:@]+\s*@?([a-zA-Z0-9_]{4,32})', re.I),
     "Telegram", "https://t.me/{}"),
    (re.compile(r'(?:^|[\s|·•,/\-])(?:facebook|fb)\s*[:@]+\s*@?([a-zA-Z0-9.]{3,40})', re.I),
     "Facebook", "https://www.facebook.com/{}"),
    (re.compile(r'(?:^|[\s|·•,/\-])reddit\s*[:@]+\s*(?:u/)?@?([a-zA-Z0-9_\-]{3,20})', re.I),
     "Reddit", "https://www.reddit.com/user/{}"),
    # 'kick' is also a verb ("kick @bob out"), so it needs the colon.
    (re.compile(r'(?:^|[\s|·•,/\-])kick\s*:\s*@?([a-zA-Z0-9_]{3,25})', re.I),
     "Kick", "https://kick.com/{}"),
    (re.compile(r'(?:^|[\s|·•,/\-])threads\s*[:@]+\s*@?([a-zA-Z0-9._]{2,30})', re.I),
     "Threads", "https://www.threads.net/@{}"),
    # No adult / creator-monetization site is read from a bio label. A line such as
    # "NOT ME | onlyfans: @fake" has the same shape as a real one, and a wrong match
    # would tie a person to an adult account. A full link the owner pasted still counts.
]

# Words that follow a platform label but aren't a handle, so we don't turn
# "IG: business inquiries" into an account.
_BIO_STOPWORDS = {"com", "net", "org", "the", "and", "for", "dm", "dms", "me", "my",
                  "business", "inquiries", "inquiry", "only", "new", "live", "now",
                  "real", "official", "email", "gmail", "yahoo", "contact", "link",
                  "below", "here", "follow", "soon", "coming", "http", "https", "www",
                  "no", "not", "none", "never", "stop", "dont", "nope"}


def _accounts_from_bio_text(bio, session=None):
    """Accounts a profile names in its bio TEXT itself, apart from the bio-link
    field: full URLs they wrote out (a link-in-bio URL is followed like any other;
    a recognized account URL is taken as is), and handles they label with a
    platform ("IG: @x"). All owner-declared, so honest, no guessing."""
    if not isinstance(bio, str) or not bio:
        return []
    sess = session or new_session()
    out = []
    for m in re.finditer(r'https?://\S+', bio):
        url = m.group(0).rstrip('.,);:]"\'')
        if not _is_web_url(url):
            continue
        host = _host_of(url)
        if _is_account_host(host) and not _allow_listed_host(host):
            if _is_content_not_account(host, urlparse(url).path):
                continue                                 # a video, repo or picture, not an account
            out.append((_label_for_link(url), url))      # a direct account link they wrote
        else:
            out.extend(expand_link_in_bio(url, session=sess))   # aggregator / personal site
    for rx, label, tmpl in _BIO_LABEL_PATTERNS:
        for m in rx.finditer(bio):
            # A handle that carries on past the match ("@alice-smith" cut to "alice",
            # or the "https" of a pasted link) is not the name they wrote; a wrong
            # half-name would point at somebody else's account, so skip it.
            # Accented letters, combining marks and a second @ ("name@mail.com") all
            # count as carrying on ("maría" must not become "mar").
            rest = bio[m.end():]
            if (re.match(r"[\w@]|[.\-:/]+[\w/]", rest)
                    or unicodedata.category(rest[:1] or " ") in ("Mn", "Mc", "Me", "Cf")):
                continue                     # incl. combining marks and invisible joiners
            # Belt and braces for the rule above the pattern list.
            if _is_adult_host(_host_of(tmpl)):
                continue
            # Only a sentence's closing dot is trimmed; a leading or trailing
            # underscore is part of the name ("_alice_" is not "alice").
            handle = m.group(1).rstrip('.')
            if not handle.isascii() or handle.startswith(('.', '-')):
                continue
            if 2 <= len(handle) <= 30 and handle.lower() not in _BIO_STOPWORDS:
                out.append((label, tmpl.format(quote(handle, safe=''))))
    return out


def _search_handle_accounts(username, session=None):
    """Keyless web search of the exact handle: returns recognized-platform profiles
    where that same handle appears, as (label, url). No API key, it scrapes
    DuckDuckGo's HTML endpoint. These are 'same handle on the web' leads, found from
    real indexed results, not by guessing a URL: a distinctive handle is almost
    certainly the same person, a common one may surface a namesake, so they are kept
    apart from the bio-confirmed links and meant to be checked with the reverse image
    search. The result URLs are only displayed, never fetched, so no SSRF surface.
    Best-effort: search engines throttle automated queries, and on a throttle this
    just returns nothing (never an error, never a fake), the rest of the pivots are
    unaffected."""
    if not username or username.lower() in _RESERVED_HANDLES:
        return []
    sess = session or new_session()
    norm = re.sub(r"[._\-]", "", username.lower())
    found, seen = [], set()

    def consider(url):
        url = html.unescape(url.split("#")[0]).rstrip("/")
        if not re.match(r"(?i)^https://", url):
            return
        host = _host_of(url)
        # Skip the subject's own TikTok (it's the account we looked up) and anything
        # off a known platform. The handle must be a real path segment, not a loose
        # substring, so "alex" can't match "alexander".
        if host == "tiktok.com" or not _is_account_host(host):
            return
        # A single piece of content (a video, a repo, an embedded avatar image) is
        # not an account page, even when its first path segment equals the handle.
        segs = [s for s in (urlparse(url).path or "").lower().lstrip("/").split("/") if s]
        # youtube.com/NAME is an older channel address. It is let through here only,
        # where that one segment must equal the handle being searched.
        old_channel = (host == "youtube.com" and len(segs) == 1
                       and segs[0] == username.lower()               # the exact name
                       and re.fullmatch(r"[a-z0-9]+", segs[0])       # those names are plain
                       and segs[0] not in ("watch", "playlist", "shorts", "results", "feed",
                                           "embed", "live", "redirect", "about"))
        if not old_channel and _is_content_not_account(host, urlparse(url).path):
            return
        cand = segs[0].lstrip("@") if segs else ""
        if not cand or re.sub(r"[._\-]", "", cand) != norm:
            return
        key = host + "/" + cand
        if key in seen:
            return
        seen.add(key)
        found.append((_label_for_link(url), url))

    try:
        r = _get_no_saved_login(sess, "https://html.duckduckgo.com/html/", 10,
                                params={"q": f'"{username}"'}, headers={"User-Agent": UA})
        try:
            body = r.text
        finally:
            r.close()
        for raw in re.findall(r"uddg=([^&\"']+)", body):
            consider(unquote(raw))
    except Exception:
        pass
    return found[:12]


# Platforms that reliably 404 for a fake handle (200 only for a real one), so a
# same-handle existence check is meaningful. Instagram / X / Twitch / Reddit are
# deliberately NOT here: they answer the same for a real and a fake name, so a hit
# there would prove nothing.
# Each platform here was empirically vetted: a known-real handle returns HTTP 200 and
# two different junk handles do NOT, so a 200 is real evidence the account exists, not
# a guess. Login-walled or soft-404 sites (Instagram, X, Threads, Reddit, Twitch,
# Steam, Spotify, Telegram, Bluesky, ...) were tested and REJECTED because they answer
# 200 for any name, which would falsely surface a namesake. The probe only ever keeps a
# 200, so a 403/404/redirect is treated as "not found", never as the profile existing.
#
# An entry is (label, check_url) or (label, check_url, display_url). The check_url is
# requested; the display_url (when given) is what the user is shown. That split lets us
# check a platform's clean JSON API - which 404s for a non-user and so can't be fooled
# by a site route like github.com/about - while still linking to the human profile page.
_PROBE_PLATFORMS = [
    ("YouTube",     "https://www.youtube.com/@{}"),
    # GitHub and Chess.com are checked via their public APIs (route-immune: a non-user
    # is a clean 404), then shown as the normal profile URL.
    ("GitHub",      "https://api.github.com/users/{}", "https://github.com/{}"),
    ("Snapchat",    "https://www.snapchat.com/add/{}"),
    ("SoundCloud",  "https://soundcloud.com/{}"),
    ("Patreon",     "https://www.patreon.com/{}"),
    ("Tumblr",      "https://www.tumblr.com/{}"),
    ("Roblox",      "https://www.roblox.com/user.aspx?username={}"),
    ("Linktree",    "https://linktr.ee/{}"),
    ("Behance",     "https://www.behance.net/{}"),
    ("Chess.com",   "https://api.chess.com/pub/player/{}", "https://www.chess.com/member/{}"),
    ("Pastebin",    "https://pastebin.com/u/{}"),
    ("Flickr",      "https://www.flickr.com/people/{}"),
    # Vetted additions. Each puts the handle under a DEDICATED profile namespace
    # (/user/, /@, /u/, /profile/) or a clean API, so a 200 means a real user with that
    # name, not a site route - bare-root templates (host/{handle}) were rejected because
    # pages like github.com/about or goodreads.com/book also answer 200 and aren't people.
    ("Wattpad",     "https://www.wattpad.com/user/{}"),
    ("Product Hunt","https://www.producthunt.com/@{}"),
    ("Docker Hub",  "https://hub.docker.com/u/{}"),
    ("MyAnimeList", "https://myanimelist.net/profile/{}"),
    ("Gravatar",    "https://api.gravatar.com/v3/profiles/{}", "https://gravatar.com/{}"),
    ("Mastodon",    "https://mastodon.social/@{}"),
    ("Rumble",      "https://rumble.com/user/{}"),
    ("Untappd",     "https://untappd.com/user/{}"),
]

# Handles that are themselves a common site-route or generic word. No platform can
# tell a real "@news" user from its own /news page, so for one of these we skip the
# same-handle probes entirely rather than surface a pile of site pages as "accounts".
# A normal personal handle (charlidamelio, thyfwx) is never in here, so real lookups
# are untouched; this only spares the pathological word-handle case.
_RESERVED_HANDLES = {
    "about", "home", "help", "login", "signin", "signup", "register", "explore",
    "settings", "search", "blog", "jobs", "careers", "team", "teams", "pricing",
    "features", "contact", "support", "store", "shop", "user", "users", "admin",
    "api", "app", "apps", "dashboard", "profile", "account", "accounts", "news",
    "docs", "terms", "privacy", "security", "download", "downloads", "premium",
    "pro", "plus", "new", "popular", "trending", "discover", "browse", "feed",
    "notifications", "messages", "mail", "faq", "legal", "status", "developers",
    "developer", "partners", "press", "media", "advertise", "ads", "brand",
    "mobile", "web", "index", "main", "default", "test", "demo", "sample",
    "example", "info", "logout", "signout", "auth", "oauth", "static", "assets",
    "all", "public", "private", "official", "music", "art", "video", "photos",
    "book", "list", "group", "quotes", "genres",
}


def _get_no_saved_login(sess, url, timeout, hops=10, params=None, headers=None):
    """GET that follows redirects by hand and returns the last response. The HTTP
    library looks the host up in the user's ~/.netrc again on every redirect it
    follows itself, so `auth=_no_auth` on the first request alone is not enough;
    here it is passed on each hop, and no saved login goes to any of them."""
    cur, r = url, None
    extra = {"headers": headers} if headers else {}
    if params:                               # the query belongs to the first address only
        extra["params"] = params
    for _ in range(hops + 1):
        r = sess.get(cur, timeout=timeout, allow_redirects=False, stream=True, auth=_no_auth,
                     **extra)
        extra.pop("params", None)
        loc = None
        if r.status_code in (301, 302, 303, 307, 308):
            loc = (getattr(r, "headers", None) or {}).get("Location")
        nxt = urljoin(cur, loc) if loc else ""
        if not nxt.startswith(("http://", "https://")):
            return r
        r.close()
        cur = nxt
    return r


def handle_checks_skipped(username):
    """True when the automatic username checks do not run for this handle, because
    it is a common site word (news, about) that would match pages, not people."""
    return bool(username) and username.lower() in _RESERVED_HANDLES


def _same_handle_probes(username, session=None):
    """Check the exact handle on the platforms that reliably 404 for a fake name and
    return the ones that resolve, as (label, url). These are UNVERIFIED same-handle
    hits (a distinctive handle is likely the person, a common one may be a namesake),
    shown in the 'same username elsewhere' group, never as confirmed accounts. The
    hosts are fixed platform domains, so there is no SSRF surface."""
    if not username or username.lower() in _RESERVED_HANDLES:
        return []
    sess = session or new_session()

    # Each candidate is (label, url-to-check, url-to-show); the shown URL defaults to
    # the checked one unless the entry gives a separate display URL (the API case).
    def cands_for(name):
        u = quote(name, safe="")
        return [(e[0], e[1].format(u), (e[2] if len(e) > 2 else e[1]).format(u))
                for e in _PROBE_PLATFORMS]

    cands = cands_for(username)

    def check(item):
        label, check_url, disp_url = item
        try:
            r = _get_no_saved_login(sess, check_url, timeout=8)
            code, final = r.status_code, getattr(r, "url", None)
            r.close()
            if code != 200:
                return None
            # An API lookup (the entries with a separate display URL) must be answered
            # from the address that was asked for. If the API redirected to some other
            # record, the answer is about a different account, not this name.
            if check_url != disp_url:
                if not isinstance(final, str):
                    return None              # no final address to check: not a match
                asked, got = urlparse(check_url), urlparse(final)
                if ((got.hostname or "").lower() != (asked.hostname or "").lower()
                        or got.path.rstrip("/").lower() != asked.path.rstrip("/").lower()
                        or got.query != asked.query):
                    return None
            return (label, disp_url)
        except Exception:
            return None

    def says_no(item):
        try:
            r = _get_no_saved_login(sess, item[1], timeout=8)
            code = r.status_code
            r.close()
            return item[0], code in (404, 410)
        except Exception:
            return item[0], False

    # Cap the concurrency so the probes go in a few small waves rather than one big
    # burst. Firing all of them at once made a real account occasionally time out and
    # vanish from one run to the next; a real 200 still confirms it, but the smaller
    # bursts keep a genuine account from being missed on a fluke.
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(10, len(cands))) as ex:
        hits = [r for r in ex.map(check, cands) if r]
        if not hits:
            return []
        # A site can start answering 200 for every name (a bot check page, a soft
        # "not found"), sometimes only now and then. Ask each site that said yes about
        # a name nobody has. Its yes is kept only when it clearly says no to that one;
        # a yes, an error or no answer means its word cannot be trusted today.
        # The name is kept short enough to be a valid username everywhere.
        junk = "zq" + "".join(random.choices(string.ascii_lowercase + string.digits, k=13))
        said_yes = {label for label, _ in hits}
        control = [c for c in cands_for(junk) if c[0] in said_yes]
        honest = {label for label, ok in ex.map(says_no, control) if ok}
        return [h for h in hits if h[0] in honest]


# Photo-match: an optional, automated identity check. If a same-handle candidate's
# profile photo is the same image as the TikTok avatar, it is provably the same
# person. Needs Pillow (the launcher installs it); without it, photo-match is simply
# skipped and the other verification paths still work. Images are read in memory and
# discarded, never saved to disk.
try:
    from PIL import Image as _PILImage
except Exception:
    _PILImage = None

_PHOTO_MATCH_MAX = 10        # max perceptual-hash distance to call it the same photo


def _dhash(img_bytes, size=8):
    """A difference perceptual hash of an image: robust to resize/re-encode, so the
    same photo served at different sizes still matches. None if Pillow is missing or
    the bytes aren't a readable image."""
    if _PILImage is None or not img_bytes:
        return None
    try:
        im = _PILImage.open(io.BytesIO(img_bytes)).convert("L").resize((size + 1, size))
        px = im.tobytes()                        # one byte per grayscale pixel, row-major
        bits = 0
        for r in range(size):
            row = r * (size + 1)
            for c in range(size):
                bits = (bits << 1) | (1 if px[row + c] < px[row + c + 1] else 0)
        return bits
    except Exception:
        return None


def _is_flat_image(img_bytes):
    """True if the image is one flat colour (a blank or default avatar), False if it
    has any real detail, None if Pillow is missing or the bytes aren't readable.
    Judged by how far each colour channel spreads, so a picture made of horizontal
    bands or a top to bottom fade is not mistaken for a blank one."""
    if _PILImage is None or not img_bytes:
        return None
    try:
        px = _PILImage.open(io.BytesIO(img_bytes)).convert("RGB").resize((16, 16)).tobytes()
    except Exception:
        return None
    # Each colour channel on its own: red beside a green of the same brightness is
    # two colours, and one solid colour is flat whatever the colour.
    return bool(px) and all(max(px[c::3]) - min(px[c::3]) < 16 for c in range(3))


def _looks_photographic(img_bytes):
    """True if the avatar looks like a real photograph (so a reverse-image / face
    search is worth offering), False if it looks like a flat logo, graphic, or
    near-solid image, None if Pillow is missing or the bytes aren't readable.

    Heuristic, Pillow only: a logo or blank avatar is dominated by a single flat
    colour, while a photo's colours are spread out. Measured on a real avatar set, it
    kept every human face (charlidamelio, mrbeast, the Rock, ...) and rejected most
    brand logos (NASA, Nike, Netflix, ...); the few it lets through are busy colourful
    crests. It leans toward SHOWING the finder; a face on a large plain backdrop can
    still read as flat, and then only the Yandex finder is hidden."""
    if _PILImage is None or not img_bytes:
        return None
    try:
        im = _PILImage.open(io.BytesIO(img_bytes)).convert("RGB").resize((64, 64))
    except Exception:
        return None
    px = im.tobytes()
    counts = {}
    for i in range(0, len(px), 3):
        c = px[i:i + 3]
        counts[c] = counts.get(c, 0) + 1
    total = sum(counts.values())
    if not total:
        return None
    dominant = max(counts.values()) / total
    return dominant <= 0.40 and len(counts) >= 64


def _hamming(a, b):
    return bin(a ^ b).count("1")


def _fetch_image_bytes(url, session):
    """SSRF-guarded fetch of an image, read into memory and never written to disk.
    Follows up to two redirects, re-validating EACH hop (https only, host resolves
    to a public IP, pinned for the connect), so a redirect can't slip past the check
    to an internal host. Content-type must be an image; size-capped. Returns bytes
    or None."""
    if not _is_web_url(url):
        return None
    cur = url
    for _ in range(3):
        cur, host = _ascii_host_url(cur)
        ip = _safe_resolve(host) if host else None
        if not ip:
            return None
        try:
            with _pinned_dns(host, ip):
                r = session.get(cur, timeout=6, stream=True, allow_redirects=False,
                                auth=_no_auth)
                if r.status_code in (301, 302, 303, 307, 308):
                    loc = r.headers.get("Location", "")
                    r.close()
                    cur = urljoin(cur, loc)
                    continue
                if r.status_code != 200 or "image" not in r.headers.get("Content-Type", "").lower():
                    r.close()
                    return None
                chunks, total = [], 0
                for chunk in r.iter_content(16384):
                    chunks.append(chunk)
                    total += len(chunk)
                    if total > 3_000_000:        # 3 MB cap
                        break
                r.close()
                return b"".join(chunks)
        except Exception:
            return None
    return None


def _og_image(page):
    """The og:image (profile photo for link previews) declared on a page, or None."""
    m = (re.search(r'<meta[^>]+property=["\']og:image["\'][^>]+content=["\']([^"\']+)', page, re.I)
         or re.search(r'<meta[^>]+content=["\']([^"\']+)["\'][^>]+property=["\']og:image', page, re.I))
    return html.unescape(m.group(1)) if m else None


# Path words that introduce an account name on these sites (hub.docker.com/u/NAME).
# A link that stops at the word itself (hub.docker.com/u) names nobody.
_ACCT_NAMESPACES = {
    "docker.com": {"u"}, "wattpad.com": {"user"}, "myanimelist.net": {"profile"},
    "rumble.com": {"user", "c"}, "untappd.com": {"user"}, "last.fm": {"user"},
    "pastebin.com": {"u"}, "flickr.com": {"people", "photos"}, "chess.com": {"member"},
    "snapchat.com": {"add"}, "reddit.com": {"user", "u"},
    "youtube.com": {"channel", "c", "user"}, "linkedin.com": {"in", "company"},
    "pornhub.com": {"model", "pornstar", "users"}, "manyvids.com": {"profile"},
    "spotify.com": {"user", "artist"}, "bsky.app": {"profile"}, "roblox.com": {"users"},
    "facebook.com": {"people"}, "discord.com": {"invite"}, "paypal.com": {"paypalme"},
    "gofundme.com": {"f"},
}

# Sites where the account is the subdomain (alice.tumblr.com), so an empty path
# still names somebody.
# Subdomains of those sites that are the site's own pages, not somebody's account.
_SERVICE_SUBDOMAINS = {"www", "m", "hub", "music", "web", "accounts", "login", "store",
                       "shop", "play", "apps", "mobile", "en", "help", "support", "staff", "status", "open", "blog",
                       "api", "app", "assets", "media", "cdn", "about", "engineering",
                       "daily", "docs", "developers", "on", "reader"}
# Sites where everything after the account part of the path is a tab or item of
# that account: youtube.com/@name/videos, /@name/join and twitch.tv/name/clips are
# all the account itself. Only listed sites, because elsewhere a second segment is
# something else (github.com/name/videos is a repository).
# The words are that site's own pages, which are not accounts and keep their path.
_ACCT_TABBED_HOSTS = {
    "youtube.com": {"watch", "playlist", "shorts", "live", "results", "feed", "embed",
                    "redirect", "hashtag", "clip", "post"},
    "twitch.tv": {"videos", "directory", "clip", "collections", "p"},
    "roblox.com": {"games", "catalog", "groups", "communities", "library", "bundles"},
}


def _acct_key(url):
    """Identity key for an account URL, (host, handle), used to tell whether two
    links are the same account. The handle is the whole path, lowercased (a channel
    id or invite code keeps its case), without a trailing slash, a tab of the page
    (/videos, /profile) or a leading @. Using the whole path means two accounts on
    one site get different keys whatever shape that site's addresses take, and a
    shape this does not know simply fails to match. A page named by a query keeps
    the part that names the account (?id=, ?username=). The handle is "" when the
    URL names no account; callers must never match on that."""
    host = _host_of(url)
    try:
        parts = urlparse(url)
        raw = [s for s in (parts.path or "").split("/") if s]
    except ValueError:                       # a malformed URL names no account
        return (host, "")
    segs = [s.lower() for s in raw]
    if not segs:
        # alice.tumblr.com, alice.medium.com: the subdomain is the account, and it is
        # already in host. A bare site root, or a service subdomain, names nobody.
        labels = host.split(".")
        named = len(labels) >= 3 and labels[0] not in _SERVICE_SUBDOMAINS
        return (host, "/" if named else "")
    words = next((w for h, w in _ACCT_NAMESPACES.items()
                  if host == h or host.endswith("." + h)), ())
    spaced = segs[0] in words and not segs[0].startswith("@")
    pages = next((w for h, w in _ACCT_TABBED_HOSTS.items()
                  if host == h or host.endswith("." + h)), None)
    if pages is not None and segs[0] not in pages:
        n = 2 if spaced else 1
        segs, raw = segs[:n], raw[:n]        # drop the tabs of the account page
    if segs[0].startswith("@"):
        # /@user is a handle, never a path word. YouTube keeps the @, because
        # youtube.com/@name and the older youtube.com/name can be two channels.
        if not (host == "youtube.com" or host.endswith(".youtube.com")):
            segs[0] = segs[0].lstrip("@")
    elif spaced:
        if len(segs) < 2:
            return (host, "")                # the path word alone names nobody
        if segs[0] in ("channel", "invite", "artist"):
            segs[1] = raw[1]                 # an id or invite code is case sensitive
        if segs[0] == "u" and "user" in words:
            segs[0] = "user"                 # reddit: /u/NAME is /user/NAME
    if host == "discord.gg":
        segs[0] = raw[0]                     # an invite code is case sensitive
    if (len(segs) == 1 and (host == "facebook.com" or host.endswith(".facebook.com"))
            and not segs[0].endswith(".php")):
        segs[0] = segs[0].replace(".", "")   # Facebook ignores dots in a profile name
    handle = "/".join(segs)
    if not handle:
        return (host, "")
    # Two pages name the account in the query, not the path. Only the parameter that
    # names it counts; a tracking parameter such as ?ref=share names nobody.
    param = next((q for h, page, q in (("facebook.com", "profile.php", "id"),
                                       ("roblox.com", "user.aspx", "username"))
                  if segs[-1] == page and (host == h or host.endswith("." + h))), None)
    if param:
        who = re.search(rf"(?:^|&){param}=([^&#]+)", parts.query or "", re.I)
        if not who:
            return (host, "")
        handle += "?" + param + "=" + who.group(1).lower()
    elif segs[-1].endswith((".php", ".aspx")) and parts.query:
        return (host, "")                    # some other page that takes its subject from the query
    return (host, handle)


def _verify_same_handle(candidates, username, anchors=None, subject_hash=None, session=None):
    """Fetch each same-handle candidate's page and weigh two kinds of signal.

    PROOF (the owner actively tied the accounts together): the page links back to
    the subject's TikTok, OR links to one of their already-confirmed accounts (the
    anchors). Either is something only the owner places, so the candidate is treated
    as confirmed-theirs and the real accounts that page lists are pulled in too.

    A LEAD, not proof: the candidate's profile photo is the same image as the TikTok
    avatar (perceptual-hash match). A profile photo is public and copyable, so a
    same handle plus the same picture is a strong lead but NOT proof of identity -
    an impostor could lift the avatar. So a photo-only match is never confirmed; it
    is flagged so the unverified listing can mark it as the stronger lead to check.

    Returns (verified_urls, extras, photo_leads): confirmed-theirs candidate URLs,
    the other real accounts those proven pages list, and the URLs that matched only
    on the photo. A JS-walled page just yields nothing. Fixed platform hosts (plus
    the photo fetch, which is SSRF-guarded)."""
    if not (candidates and username):
        return set(), [], set()
    sess = session or new_session()
    anchors = anchors or set()
    verified, extras, photo_leads = set(), [], set()

    def probe(item):
        _, url = item
        final, page = _fetch_public_html(url, sess)
        if not page:
            return None
        urls = _extract_destination_links(page, _host_of(final or url))
        # The backlink must name this exact account: al.ice and alice are two people.
        # A full stop that ends a sentence can trail the name in page text.
        # The host must be tiktok.com itself, not a name that merely ends with it.
        # Page data often holds the bio as escaped text (\n, \/, \u003e). Decode
        # those first so an address after one is read the same as in plain text.
        text = re.sub(r"\\u([0-9a-fA-F]{4})", lambda m: chr(int(m.group(1), 16)), page)
        text = re.sub(r"\\([nrt/])", lambda m: "/" if m.group(1) == "/" else " ", text)

        def after_label(m):
            # "TikTok:tiktok.com/@name" follows a plain label and counts. After a
            # colon inside another address (example.org/foo:tiktok.com/@name) it
            # does not: the word before the colon then holds a dot (a host name) or
            # a scheme, or starts or ends with a slash (a path).
            i = m.start()
            if i == 0 or text[i - 1] != ":":
                return True
            # Page text can hold a line break or space as an entity (&#10;, &nbsp;).
            before = html.unescape(text[max(0, i - 2048):i - 1])
            # Matched on the reversed text, so the scan runs once from the colon.
            word = re.match(r"[^\s\"'<>()\[\]{}]*", before[::-1]).group(0)[::-1]
            if len(word) == len(before) and i > 2048:
                return False                 # no word start in sight: not a plain label
            return ("." not in word and "://" not in word
                    and not word.startswith("/") and not word.endswith("/"))

        proven = any(m.group(1).lower() in ("", "www.", "m.")
                     and m.group(2).lower().rstrip(".") == username.lower().rstrip(".")
                     and after_label(m)
                     for m in re.finditer(
                         # The host must start the address: after a scheme or a bare
                         # "//" that itself starts an address, or as plain text that is
                         # not glued to anything that would make it part of another one.
                         # An unquoted attribute (href=https://...) is valid HTML too.
                         r"(?:(?:(?<![A-Za-z0-9._%~\-/=?&#@])|(?<=\s)[\w:.\-]+\s*=\s*)https?://"
                         r"|(?:(?<![A-Za-z0-9._%~\-/=?&#@:])|(?<=\s)[\w:.\-]+\s*=\s*)//"
                         r"|(?<![A-Za-z0-9._%~\-/=?&#@]))"
                         r"((?:[a-z0-9\-]+\.)*)tiktok\.com/@([\w.\-]+)",
                         text, re.I))
        if not proven:
            proven = any(k[1] and k in anchors                                # links a known account
                         for k in map(_acct_key, urls))
        if proven:
            return ("proof", url, [(_label_for_link(u), u) for u in urls])
        # No owner-placed link, so not confirmed. A matching profile photo is a
        # strong lead but spoofable (the avatar is public), so flag it, don't
        # confirm. Only when the subject's avatar has real detail, so a blank /
        # default / near-empty picture can't match another blank one.
        if subject_hash is not None and bin(subject_hash).count("1") >= 8:
            og = _og_image(page)
            cand_hash = _dhash(_fetch_image_bytes(og, sess)) if og else None
            if (cand_hash is not None and bin(cand_hash).count("1") >= 8
                    and _hamming(subject_hash, cand_hash) <= _PHOTO_MATCH_MAX):
                return ("photo", url, None)
        return None

    with concurrent.futures.ThreadPoolExecutor(max_workers=min(16, len(candidates))) as ex:
        for res in ex.map(probe, candidates):
            if not res:
                continue
            kind, url, page_accounts = res
            if kind == "proof":
                verified.add(url)
                extras.extend(page_accounts or [])
            else:
                photo_leads.add(url)
    return verified, extras, photo_leads


def resolve_pivots(data, session=None):
    """Do the network work for pivots and return three display groups:
      shared  : accounts proven to be theirs - the bio link, accounts off their own
                link-in-bio page / personal site / bio text, AND any same-handle
                account whose page links back to this TikTok (proof the owner tied
                the two together), plus the accounts that page lists.
      web     : the same handle found ELSEWHERE but NOT proven - a direct check on
                the platforms that reliably 404 for fakes (GitHub, YouTube, Snapchat,
                SoundCloud, Patreon, Tumblr, Roblox, Linktree, Behance,
                Chess.com, Pastebin, Flickr) plus a keyless web search of the handle.
                A distinctive handle is almost certainly them, a common one may be a
                namesake, so it is labelled to verify with the photo.
      finders : tools to confirm identity yourself - a reverse image search of the
                avatar, a web search of the handle, and a Wayback snapshot if one
                exists.
    No same-handle URL is ever sold as confirmed unless its page backlinks here."""
    sess = session or new_session()
    probed = probe_pivots(osint_pivots(data), session=sess)
    finders, shared, seen = [], [], set()

    def add_shared(label, url):
        key = _dedupe_key(url)
        if key in seen:
            return
        seen.add(key)
        shared.append((label, url))

    for label, url, status in probed:
        if label in ("Wayback", "ID search"):
            if status == "exists":               # only when it'll actually surface something
                finders.append((label, url))
        elif label in _THEIR_LINKS:
            add_shared(label, url)
        else:
            finders.append((label, url))
    for label, url in expand_link_in_bio(data.get("bio_link"), session=sess):
        add_shared(label, url)
    for label, url in _accounts_from_bio_text(data.get("bio"), session=sess):
        add_shared(label, url)

    # Same-handle candidates (reliable platform checks + keyless web search), deduped
    # against everything already confirmed and against each other.
    username = data.get("username")
    candidates, cseen = [], set()

    def add_cand(label, url):
        key = _dedupe_key(url)
        if key in seen or key in cseen:
            return
        cseen.add(key)
        candidates.append((label, url))

    for label, url in _same_handle_probes(username, session=sess):
        add_cand(label, url)
    for label, url in _search_handle_accounts(username, session=sess):
        add_cand(label, url)
    # An adult / creator-monetization account is shown only when the owner linked it
    # (those arrive through the bio paths above). A same-handle one is dropped before
    # any proving step, since a copied photo or a link on somebody else's page is not
    # the owner saying it is theirs.
    candidates = [(l, u) for l, u in candidates if not _is_adult_host(_host_of(u))]

    # Promote any candidate whose page backlinks to this TikTok, links to an account
    # already confirmed theirs, or uses the SAME profile photo as this TikTok, and
    # pull the accounts those proven pages list. The rest stay unverified.
    anchors = {k for k in (_acct_key(u) for _, u in shared if _host_of(u)) if k[1]}
    av_bytes = _fetch_image_bytes(data.get("avatar"), sess) if data.get("avatar") else None
    subject_hash = _dhash(av_bytes)
    verified, extras, photo_leads = _verify_same_handle(
        candidates, username, anchors=anchors, subject_hash=subject_hash, session=sess)
    for label, url in candidates:
        if url in verified:
            add_shared(label, url)
    for label, url in extras:
        # Listed on a proven page, not placed by this owner, so the same rule holds.
        if not _is_adult_host(_host_of(url)):
            add_shared(label, url)
    # Whatever's left over is unverified, deduped against EVERYTHING now confirmed
    # (incl. accounts pulled off the proven pages), so nothing shows in both groups.
    # A same-handle profile whose photo also matches the avatar is the strongest of
    # the unverified leads (still spoofable, so not confirmed), so it is marked and
    # floated to the top of the group.
    web, wseen = [], set()
    for label, url in candidates:
        if url in verified:
            continue
        # An adult / creator-monetization account is only ever shown when PROVEN
        # theirs (it reached `verified` above via a backlink or cross-reference).
        # A same-handle one that didn't prove out is dropped here, never floated as
        # an unverified "maybe", so the tool can't falsely tie a namesake to it.
        if _is_adult_host(_host_of(url)):
            continue
        key = _dedupe_key(url)
        if key in seen or key in wseen:
            continue
        wseen.add(key)
        note = "same photo — strong lead" if url in photo_leads else ""
        web.append((label, url, note))
    web.sort(key=lambda row: row[2] == "")   # photo-matched leads first

    # Tune the avatar finders to what the picture actually is. A blank / solid-color
    # avatar is useless to either engine, so both go. A flat logo or graphic is no good
    # for a FACE match, so Yandex (the face one) goes, but Google Lens stays since it's
    # the one that's good at logos, products, and places. A real photograph keeps both.
    # When the avatar can't be read at all, nothing is hidden on a guess.
    if subject_hash is not None:
        drop = set()
        if _is_flat_image(av_bytes):                             # blank / solid colour
            drop = {"Yandex (reverse image)", "Google Lens"}
        elif _looks_photographic(av_bytes) is False:             # a flat logo / graphic
            drop = {"Yandex (reverse image)"}
        if drop:
            finders = [(l, u) for l, u in finders if l not in drop]

    return finders, shared[:18], web[:16]


def probe_pivots(pivots, session=None):
    """HEAD-check pivot URLs whose platforms reliably distinguish real vs
    fake usernames via HTTP status. Currently that is only YouTube. See the
    comment on _PROBE_LABELS. Returns 3-tuples (label, url, status):
      'exists'  : 200 (account is there)
      'missing' : 404 (definitive no)
      'unknown' : anything else (timeout, 5xx, etc.)
      None      : not a probed platform; just show the URL."""
    sess = session or new_session()

    def check(item):
        label, url = item
        if label not in _PROBE_LABELS:
            return (label, url, None)
        try:
            if label == "Wayback":
                # The pivot URL ends in ".../web/*/tiktok.com/@handle"; ask the
                # availability API whether any snapshot exists for that target.
                # Decode the handle (percent-encoded upstream) and let requests
                # re-encode the query param exactly once; the availability API
                # reports no match unless ?url= is encoded. When a snapshot
                # exists, show that real capture URL (guaranteed to load) rather
                # than a wildcard calendar that may not resolve.
                target = unquote(url.split("/web/*/", 1)[-1])
                # The availability API is flaky under load and can return empty
                # for a profile that IS archived, so try twice before believing
                # there's no snapshot.
                snap = {}
                for attempt in (1, 2):
                    try:
                        r = sess.get("https://archive.org/wayback/available",
                                     params={"url": target}, timeout=6)
                        snap = (r.json().get("archived_snapshots") or {}).get("closest") or {}
                    except Exception:
                        snap = {}
                    if snap.get("url"):
                        break
                    if attempt == 1:
                        time.sleep(0.6)
                if snap.get("url"):
                    return (label, snap["url"], "exists")
                return (label, url, "missing")
            if label == "ID search":
                # Offer the stable-id search only when the id is actually indexed.
                m = re.search(r"q=tiktok\+(\d+)", url)
                uid = m.group(1) if m else None
                return (label, url, "exists" if _stable_id_indexed(uid, sess) else "missing")
            # GET with the body streamed (never read) is more reliable across
            # these sites than HEAD, which some answer wrongly or reject.
            r = _get_no_saved_login(sess, url, timeout=6)
            code = r.status_code
            r.close()
            if code == 200:
                return (label, url, "exists")
            if code in (404, 410):
                return (label, url, "missing")
            return (label, url, "unknown")
        except Exception:
            return (label, url, "unknown")

    if not any(label in _PROBE_LABELS for label, _ in pivots):
        return [(label, url, None) for label, url in pivots]
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        return list(ex.map(check, pivots))


# Bio-link schemes that are never merely informational: opening one could leak
# credentials, reach a local file, or launch an app. We never make them
# clickable; in flags mode we also call them out so the investigator notices.
_RISKY_LINK_SCHEMES = {"file", "smb", "ssh", "ftp", "vnc", "data", "javascript", "jar", "telnet"}


def integrity_flags(data):
    """
    Heuristic flags spotted purely from the data we already pulled. Returns a
    list of (severity, message) tuples where severity is 'warn' | 'info' | 'ok'.
    No new network calls. Heuristics are inference, not proof.
    """
    flags = []
    if not isinstance(data, dict) or data.get("type") != "account":
        return flags

    followers = data.get("followers") if isinstance(data.get("followers"), int) else None
    following = data.get("following") if isinstance(data.get("following"), int) else None
    videos    = data.get("videos")    if isinstance(data.get("videos"), int)    else None
    created_unix = data.get("account_created_unix")
    age_days = None
    if isinstance(created_unix, (int, float)) and created_unix > 0:
        try:
            age_days = (datetime.now(UTC) - datetime.fromtimestamp(int(created_unix), UTC)).days
        except Exception:
            age_days = None

    # Bought / farmed signals.
    if videos is not None and followers is not None:
        if videos == 0 and followers >= 10_000:
            flags.append(("warn",
                f"0 videos but {followers:,} followers, possibly bought or farmed"))
        elif videos is not None and 0 < videos < 5 and followers >= 100_000:
            flags.append(("warn",
                f"only {videos} videos but {followers:,} followers, an unusual ratio"))

    # Rapid-growth signal.
    if age_days is not None and followers is not None:
        if age_days < 180 and followers >= 100_000:
            flags.append(("warn",
                f"account is only {age_days} days old but has {followers:,} followers, rapid growth"))

    # Follow-farm pattern.
    if following is not None and followers is not None and following > 0:
        if following >= 1000 and following > max(followers, 1) * 3:
            flags.append(("info",
                f"follows {following:,} but only {followers:,} followers, a follow-back farm pattern"))

    # Handle / nickname change signals (the data is already in the page JSON).
    now = datetime.now(UTC).timestamp()
    uid_mod = data.get("unique_id_modify_time")
    if isinstance(uid_mod, (int, float)) and uid_mod > 0:
        days_since = int((now - uid_mod) / 86400)
        if days_since < 90 and age_days is not None and age_days > 730:
            yrs = age_days // 365
            flags.append(("info",
                f"handle changed {days_since} days ago on a {yrs}-year-old account "
                "(normal on its own; only worth a look alongside other odd signals)"))

    nick_mod = data.get("nick_name_modify_time")
    if isinstance(nick_mod, (int, float)) and nick_mod > 0:
        days_since = int((now - nick_mod) / 86400)
        if days_since < 30:
            flags.append(("info", f"display name changed {days_since} days ago"))

    # Empty / placeholder shell. TikTok auto-assigns a "user1234567890" display
    # name to accounts that never set one, so a default name plus no posts and
    # no bio is the signature of an unused, throwaway, or bot-staging account.
    # Requiring all three keeps it conservative: a real lurker usually still
    # sets a name or a bio, so this won't fire on them.
    nickname = (data.get("nickname") or "").strip()
    if re.match(r"^user\d{6,}$", nickname, re.I) and videos == 0 and not data.get("bio"):
        flags.append(("info",
            "default display name, no bio, and 0 videos, so it looks like an empty or placeholder account"))

    # A bio link with a risky scheme is shown but never made clickable (see
    # _is_web_url); this flag makes sure an investigator who only opens the
    # integrity view still notices the account tried to plant such a link.
    bio_link = data.get("bio_link")
    if isinstance(bio_link, str) and bio_link and not _is_web_url(bio_link):
        scheme = bio_link.split(":", 1)[0].lower()
        if scheme in _RISKY_LINK_SCHEMES:
            flags.append(("warn",
                f"bio link uses a risky '{scheme}:' scheme, shown but not made clickable"))

    if not flags:
        flags.append(("ok",
            "Followers, age, handle history, and growth all look normal. No red flags."))
    return flags


def print_pivots_plain(data, session=None):
    """Plain-text pivots for CLI mode, in three groups: the accounts they link to
    themselves (bio link, their link-in-bio page, bio text), same-handle profiles
    a web search of the handle turns up, and the tools to verify identity yourself
    (reverse image search, handle search, Wayback). Links are shown as full URLs to
    copy or open, never made clickable. Same-handle URLs are never guessed."""
    if not osint_pivots(data):
        return
    print(Fore.CYAN + "    🧭 OSINT pivots  " + Fore.WHITE + "(checking…)")
    finders, shared, web = resolve_pivots(data, session=session)

    anchor = identity_anchor(data)
    if anchor:
        print(Fore.CYAN + "\n    Account fingerprint  "
              + Fore.WHITE + "(permanent, survives @handle changes)")
        for label, val in anchor:
            print(Fore.WHITE + f"       {label:<22} {str(val).translate(_CTRL_BYTES)}")

    def show(group):
        for i, row in enumerate(group):
            label, url = row[0], row[1]
            note = row[2] if len(row) > 2 else ""
            if i:
                print()   # a little breathing room between links
            print(Fore.WHITE + f"       {label:<12} {url.translate(_CTRL_BYTES)}"
                  + (Fore.YELLOW + f"   ← {note}" if note else ""))

    if shared:
        print(Fore.GREEN + "\n    Links they share  " + Fore.WHITE + "(confirmed)")
        show(shared)
    if web:
        print(Fore.YELLOW + "\n    Same username elsewhere  "
              + Fore.WHITE + "(unverified · check the photo)")
        show(web)
    elif data.get("username"):
        print(Fore.YELLOW + "\n    Same username elsewhere")
        if handle_checks_skipped(data["username"]):
            print(Fore.WHITE + "       not checked: this handle is a common site word, "
                              "so the automatic username checks are skipped")
        else:
            print(Fore.WHITE + "       checked the major platforms and a web search, "
                              "nothing else found under this handle")
    if finders:
        print(Fore.CYAN + "\n    Verify it's really them  "
              + Fore.WHITE + "(searches you run yourself, not auto-results)")
        show(finders)


def print_flags_plain(data):
    """Plain-text rendering of integrity flags for CLI mode."""
    flags = integrity_flags(data)
    if not flags:
        return
    print(Fore.CYAN + "    🚩 Integrity flags")
    color = {"warn": Fore.YELLOW, "info": Fore.WHITE, "ok": Fore.GREEN}
    for sev, msg in flags:
        print(color.get(sev, Fore.WHITE) + f"       {msg}")


# ------------------------------------------------------------------ reports
def reports_dir():
    if not os.path.exists("reports"):
        os.makedirs("reports")
    return "reports"


def limited_lines(data):
    """Two human lines for a real account TikTok won't serve to a logged-out
    request (audience controls, e.g. the 18+ setting): a 'who' label and a hint
    on how to read it. Shared by the CLI, the saved report, and the Rich UI."""
    u = data.get("username")
    if data.get("name_hidden"):
        who = f"@{u} (display name hidden, an invisible character)"
    elif data.get("nickname"):
        who = f"@{u} ({data.get('nickname')})"
    else:
        who = f"@{u}"
    if data.get("session_active"):
        hint = ("Your saved TikTok session didn't unlock it. It may be logged "
                "out or expired, or the account is restricted beyond the usual "
                "audience controls.")
    else:
        hint = ("TikTok has audience controls on this account (like the 18 and "
                "older setting), so looking it up without a login can't read its "
                "date or stats. Sign into TikTok in your browser and the tool can "
                "read it with that login (see the README), or the owner can turn "
                "that setting off.")
    return who, hint


def save_reports(results, prefix):
    rand = ''.join(random.choices(string.ascii_lowercase + string.digits, k=6))
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    base = os.path.join(reports_dir(), f"created_{prefix}_{stamp}_{rand}")

    with open(base + ".json", "w", encoding="utf-8") as f:
        json.dump(results, f, indent=4, ensure_ascii=False)

    with open(base + ".txt", "w", encoding="utf-8") as f:
        f.write("TikTok account creation report\n" + "=" * 44 + "\n\n")
        for r in results:
            f.write(f"Target : {_clean(r['target'])}\n")
            d = r["data"]
            if "error" in d:
                f.write(f"  ERROR: {d['error']}\n\n")
                continue
            if d.get("type") == "account":
                f.write(f"  Username       : @{d.get('username')}\n")
                f.write(f"  Account created: {d.get('account_created')}\n")
                f.write(f"  Nickname       : {d.get('nickname')}\n")
                f.write(f"  Verified       : {d.get('verified')}\n")
                f.write(f"  Private        : {d.get('private')}\n")
                f.write(f"  Followers      : {_count(d.get('followers'))}\n")
                f.write(f"  Likes          : {_count(d.get('likes'))}\n")
                f.write(f"  Videos         : {_count(d.get('videos'))}\n")
                f.write(f"  Bio            : {d.get('bio')}\n")
                f.write(f"  User ID        : {_clean(d.get('user_id'))}\n")
            elif d.get("type") == "video":
                f.write(f"  Video uploaded : {d.get('uploaded')}\n")
                f.write(f"  (video id {d.get('video_id')})\n")
            elif d.get("type") == "limited":
                _, hint = limited_lines(d)
                f.write(f"  Username       : @{d.get('username')}\n")
                f.write(f"  Display name   : {'hidden / blank' if d.get('name_hidden') else d.get('nickname')}\n")
                f.write("  Account created: not available without a logged-in session\n")
                f.write(f"  Note           : {hint}\n")
            else:
                f.write(f"  Decoded id     : {d.get('decoded')}\n")
            f.write("\n")
    return base + ".json", base + ".txt"


# ------------------------------------------------------------------ main
_session_value = (None, None)   # cached (cookie_header, sessionid)
_session_read = False           # whether we've resolved the session yet


def _cookies_from_browser(browser):
    """Read the user's own TikTok cookies from their local browser (opt-in via
    TIKTOK_COOKIES_FROM_BROWSER=chrome|firefox|edge|brave|safari|...). Returns a
    Cookie header string, or None. Read locally at runtime with browser_cookie3,
    used in memory for the request only, never stored, logged, printed, or put in
    the repo. Never raises."""
    try:
        import browser_cookie3 as bc3
    except ImportError:
        print("  Browser reader not available. Start TokIntel with start.sh or "
              "TokIntel.app and it installs itself.")
        return None
    loader = getattr(bc3, browser, None)
    if loader is None:
        print(f"  Unknown browser '{browser}'. Try: chrome, firefox, edge, brave, safari.")
        return None
    try:
        jar = loader(domain_name="tiktok.com")
        pairs = [f"{c.name}={c.value}" for c in jar]
        return "; ".join(pairs) if pairs else None
    except Exception as e:
        print(f"  Couldn't read {browser} cookies ({type(e).__name__}); "
              "make sure you're logged into TikTok in that browser.")
        return None


def _read_session():
    """Optional TikTok session for reading accounts behind audience controls
    (e.g. the 18+ setting). Returns (cookie_header, sessionid), either may be
    None. Sources, in order: TIKTOK_COOKIE env, TIKTOK_SESSIONID env,
    TIKTOK_COOKIES_FROM_BROWSER env (your own browser's login, read locally),
    then a local gitignored tiktok_session.txt. Read once and cached. Used only
    in memory; never stored, logged, printed, or committed to the repo."""
    global _session_value, _session_read
    if _session_read:
        return _session_value
    result = (None, None)
    cookie = os.environ.get("TIKTOK_COOKIE", "").strip()
    sid = os.environ.get("TIKTOK_SESSIONID", "").strip()
    browser = os.environ.get("TIKTOK_COOKIES_FROM_BROWSER", "").strip().lower()
    if cookie:
        result = (cookie, None)
    elif sid:
        result = (None, sid)
    elif browser:
        bc = _cookies_from_browser(browser)
        if bc:
            result = (bc, None)
    else:
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "tiktok_session.txt")
        try:
            with open(path, encoding="utf-8") as f:
                val = f.read().strip()
        except OSError:
            val = ""
        if val:
            # A pasted full Cookie header has "name=value; ..."; a bare sessionid
            # doesn't. Handle either form.
            if ";" in val or val.lower().startswith("sessionid="):
                result = (val, None)
            else:
                result = (None, val)
    _session_value = result
    _session_read = True
    return result


def use_browser_session(browser):
    """Turn on the browser-login source at runtime (for the app's guided
    unlock): set it, clear the cached session, and report whether a TikTok
    login was actually found. Never raises, never exposes the cookie."""
    global _session_read, _session_value
    os.environ["TIKTOK_COOKIES_FROM_BROWSER"] = browser
    _session_read = False
    _session_value = (None, None)
    cookie, sid = _read_session()
    return bool(cookie or sid)


def _session_configured():
    """True if the user has provided an optional session (only used to word the
    message on a gated account, never to reveal the session itself)."""
    cookie, sid = _read_session()
    return bool(cookie or sid)


def new_session():
    s = requests.Session()
    s.headers.update({"User-Agent": UA, "Accept-Language": "en-US,en;q=0.9"})
    # Opt-in unlock for accounts behind TikTok's audience controls (e.g. the
    # "18 and older" setting), which a logged-out request can't read. The session
    # is read only at runtime and attached to this in-memory session; it is never
    # written to a report, a log, or the screen. Normal public accounts need none
    # of this. Use a throwaway account, never your main one (see the README).
    cookie, sid = _read_session()
    # Attach the login as tiktok.com-scoped cookies in the jar, never as a blanket
    # Cookie header. The same session also probes the OSINT platforms (youtube,
    # github, archive.org, ...), and a blanket header would send your TikTok login
    # to every one of them. Scoped jar cookies are only ever sent to tiktok.com.
    if cookie:
        for part in cookie.split(";"):
            name, sep, value = part.strip().partition("=")
            if name and sep:
                s.cookies.set(name, value, domain=".tiktok.com")
    elif sid:
        s.cookies.set("sessionid", sid, domain=".tiktok.com")
    return s


def lookup(target, session):
    """Resolve one target to its result dict. Never raises."""
    kind, val = classify(target)
    try:
        if kind == "video":
            return kind, decode_video(val)
        if kind == "id":
            return kind, decode_id(val)
        return kind, fetch_user(val, session)
    except Exception as e:
        return kind, {"error": f"{type(e).__name__}: {e}"}


def show(data, indent="    "):
    """Print a one-line human-readable result."""
    if "error" in data:
        # Amber for "couldn't load" (the account may be fine), red for a true miss.
        color = Fore.YELLOW if data.get("state") == "unavailable" else Fore.RED
        print(color + f"{indent}⚠️  {data['error']}")
    elif data.get("type") == "account":
        if data.get("account_created"):
            age = human_age(data.get("account_created_unix"))
            age_str = f" · {age}" if age else ""
            print(Fore.GREEN + f"{indent}📅 created: {data['account_created']}{age_str}  "
                  + Fore.WHITE + f"(@{data['username']}, {_count(data.get('followers'))} followers)")
        else:
            est = data.get('created_estimate_from_id')
            if est:
                print(Fore.YELLOW + f"{indent}🟡 profile found, but TikTok didn't return a creation "
                      f"date. Best estimate from the user ID: {est}")
            else:
                print(Fore.YELLOW + f"{indent}🟡 profile found, but TikTok didn't return a creation "
                      f"date (and the user ID isn't a decodable timestamp).")
    elif data.get("type") == "limited":
        who, hint = limited_lines(data)
        print(Fore.CYAN + f"{indent}🔵 {who} is a real account.")
        print(Fore.WHITE + f"{indent}   {hint}")
    elif data.get("type") == "video":
        print(Fore.GREEN + f"{indent}📅 uploaded: {data['uploaded']}")
    else:
        print(Fore.GREEN + f"{indent}📅 decoded: {data['decoded']}")


def run_batch(targets, session, show_osint=False, show_flags=False):
    print(Fore.CYAN + f"\n[+] Targets: {len(targets)}  (free mode, no API key)\n")
    results = []
    for i, target in enumerate(targets, 1):
        print(Fore.WHITE + f"[{i}/{len(targets)}] {_clean(target)}")
        kind, data = lookup(target, session)
        show(data)
        if data.get("type") == "account":
            if show_flags:
                print_flags_plain(data)
            if show_osint:
                print_pivots_plain(data, session=session)
        results.append({"target": target, "data": data})
        if kind == "user" and i < len(targets):
            time.sleep(DELAY)
    return results


def run_interactive(session, show_osint=False, show_flags=False):
    print(Fore.CYAN + "\n🔎 TikTok creation-date lookup  (free, no API key)")
    print(Fore.WHITE + "   Type a username, @handle, or profile/video URL.")
    print(Fore.WHITE + "   Press Enter on an empty line (or type 'q') to quit.\n")
    results = []
    while True:
        try:
            entry = input("🔎 username> ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            break
        if not entry or entry.lower() in {"q", "quit", "exit"}:
            break
        _, data = lookup(entry, session)
        show(data, indent="   ")
        if data.get("type") == "account":
            if show_flags:
                print_flags_plain(data)
            if show_osint:
                print_pivots_plain(data, session=session)
        results.append({"target": entry, "data": data})
    return results


def main():
    p = argparse.ArgumentParser(
        description="Get a TikTok account's creation date. Free, no API key. "
                    "Run with no arguments for interactive mode.")
    p.add_argument("targets", nargs="*",
                   help="one or more usernames / @handles / profile or video URLs")
    p.add_argument("--input", help="a single target (same as a positional arg)")
    p.add_argument("--file", help="text file with one target per line")
    p.add_argument("--osint", action="store_true",
                   help="also print OSINT pivot links (reverse image search, Wayback, cross-platform handles, bio link)")
    p.add_argument("--flags", action="store_true",
                   help="also print integrity heuristics (bought-followers / takeover / rebrand signals)")
    p.add_argument("--all", action="store_true",
                   help="shorthand for --osint --flags")
    args = p.parse_args()
    if args.all:
        args.osint = args.flags = True

    # Command-line targets: zsh (unlike bash) does NOT strip inline '# comments',
    # so a '#' token arrives as a literal arg. Treat it as start-of-comment and
    # ignore it plus everything after, so a pasted "user  # note" stays clean.
    cli = []
    for t in [*args.targets, *( [args.input] if args.input else [] )]:
        if t.strip().startswith("#"):
            break
        cli.append(t)

    # File targets: skip blank lines and whole-line '#' comments. Fail with a
    # friendly message (not a Python traceback) if the path is wrong or sealed.
    file_lines = []
    if args.file:
        try:
            with open(args.file, encoding="utf-8") as f:
                file_lines = [ln.strip() for ln in f
                              if ln.strip() and not ln.strip().startswith("#")]
        except FileNotFoundError:
            print(Fore.RED + f"❌ Could not open file: {args.file} (no such file)")
            return
        except PermissionError:
            print(Fore.RED + f"❌ Could not open file: {args.file} (permission denied)")
            return
        except OSError as e:
            print(Fore.RED + f"❌ Could not open file: {args.file} ({e})")
            return

    # de-dupe in order, drop blanks
    seen, targets = set(), []
    for t in [*cli, *file_lines]:
        t = t.strip()
        if not t or t in seen:
            continue
        seen.add(t)
        targets.append(t)

    session = new_session()

    if targets:
        results = run_batch(targets, session,
                            show_osint=args.osint, show_flags=args.flags)
        prefix = "single" if len(targets) == 1 else "batch"
    else:
        results = run_interactive(session,
                                  show_osint=args.osint, show_flags=args.flags)
        prefix = "interactive"

    successes = [r for r in results if isinstance(r.get("data"), dict) and "error" not in r["data"]]
    if successes:
        jp, tp = save_reports(results, prefix)
        print(Fore.CYAN + f"\n📁 Reports:\n   {jp}\n   {tp}\n")
    elif results:
        print(Fore.YELLOW + "\n📭 Nothing worth saving. Every lookup this session errored. No report written.\n")


if __name__ == "__main__":
    main()
