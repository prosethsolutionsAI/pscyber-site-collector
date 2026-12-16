#!/usr/bin/env python3
"""PSCyber Site Collector - Cloudflare security events (1.11.0+).

Cloudflare cannot send syslog, and this collector accepts nothing from the internet. So it PULLS: every minute,
over outbound HTTPS 443, it asks Cloudflare's GraphQL Analytics API for each zone's security events
(firewallEventsAdaptive - WAF managed rules, custom rules, rate limiting, L7 DDoS, bot and IP/country blocks;
available on every plan, kept 31 days by Cloudflare) and appends them, one JSON object per line, to
/var/log/pscyber/feeds/cloudflare.json. The Wazuh agent already reads that folder as JSON (update.sh, PSCYBER-FEEDS),
so they reach the SOC through the tunnel labelled as this customer - nothing in ossec.conf changes.

Set up by cloudflare.sh, which asks for a READ-ONLY API token (Zone -> Analytics -> Read, and Zone -> Zone -> Read to
list the zones) and keeps it in /etc/pscyber-collector/cloudflare.token (root, 0600). Run by the systemd timer
pscyber-cloudflare.timer. Python 3.9+, stdlib only.

Only NEW events: the first run starts five minutes back. Each run asks again for the last few minutes (Cloudflare
publishes events with a short delay) and skips what it already wrote, by a key per event.

    python3 cloudflare.py            # one poll (what the timer runs)
    python3 cloudflare.py --test     # check the token and list the zones, write nothing
"""
from __future__ import annotations

import json
import os
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone

ETC = "/etc/pscyber-collector"
TOKEN_FILE = f"{ETC}/cloudflare.token"
CONF_FILE = f"{ETC}/cloudflare.json"
STATE_FILE = f"{ETC}/cloudflare-state.json"
FEED = "/var/log/pscyber/feeds/cloudflare.json"
ROTATE = 50 * 1024 * 1024          # cloudflare.json -> cloudflare.json.1 (the agent reads *.json only)
API = "https://api.cloudflare.com/client/v4"
GRAPHQL = f"{API}/graphql"
PAGE = 1000                        # events per query
MAX_PAGES = 10                     # per zone per run: a flood is caught up over the next minutes, not in one go
OVERLAP = 180                      # seconds asked again each run - Cloudflare publishes with a short delay
FIRST_BACK = 300                   # the first run starts this far back: only new events, like the M365 pull
MAX_BACK = 23 * 3600               # never ask further back than this (a collector that was off for days)
KEEP_SEEN = 20000                  # event keys remembered per zone, to skip what overlaps

# Every field the rules and the AI use. If Cloudflare rejects one (fields come and go), the poll falls back
# to SAFE - the fields of Cloudflare's own documented example plus the few every event has.
FULL = ("action source datetime rayName ruleId description clientIP clientCountryName clientAsn clientASNDescription "
        "clientRequestHTTPHost clientRequestHTTPMethodName clientRequestPath clientRequestQuery clientRequestScheme "
        "userAgent edgeResponseStatus originResponseStatus kind matchIndex")
SAFE = ("action source datetime rayName ruleId clientIP clientCountryName clientAsn clientRequestHTTPHost "
        "clientRequestPath clientRequestQuery userAgent")

QUERY = """query PSCyberSecurityEvents($zone: string, $since: Time, $until: Time, $limit: uint64) {
  viewer { zones(filter: {zoneTag: $zone}) {
    firewallEventsAdaptive(filter: {datetime_geq: $since, datetime_leq: $until}, limit: $limit, orderBy: [datetime_ASC]) {
      %s
    }
  } }
}"""


def log(msg: str) -> None:
    print(msg, flush=True)


def iso(t: datetime) -> str:
    return t.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse(s: str) -> datetime:
    return datetime.strptime(s[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)


def token() -> str:
    with open(TOKEN_FILE) as f:
        t = f.read().strip()
    if not t:
        raise SystemExit(f"{TOKEN_FILE} is empty - run cloudflare.sh again")
    return t


def call(url: str, tok: str, body: dict | None = None, timeout: int = 30) -> dict:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method="POST" if data else "GET",
                                 headers={"Authorization": f"Bearer {tok}", "Content-Type": "application/json",
                                          "Accept": "application/json", "User-Agent": "pscyber-collector"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode() or "{}")
    except urllib.error.HTTPError as e:
        try:
            detail = json.loads(e.read().decode() or "{}")
        except ValueError:
            detail = {}
        msgs = "; ".join(str(x.get("message", x)) for x in (detail.get("errors") or [])) or e.reason
        raise RuntimeError(f"Cloudflare answered HTTP {e.code}: {msgs}") from None


def zones(tok: str) -> list[dict]:
    """The zones this token can read (Zone -> Zone -> Read), or the ones cloudflare.sh pinned."""
    try:
        conf = json.load(open(CONF_FILE))
        if conf.get("zones"):
            return conf["zones"]
    except (OSError, ValueError):
        pass
    out, page = [], 1
    while page <= 20:
        d = call(f"{API}/zones?per_page=50&page={page}", tok)
        out += [{"id": z["id"], "name": z["name"]} for z in d.get("result") or []]
        if page >= int((d.get("result_info") or {}).get("total_pages") or 1):
            break
        page += 1
    return out


def query(tok: str, zone: str, since: str, until: str, fields: str) -> list[dict]:
    d = call(GRAPHQL, tok, {"query": QUERY % fields,
                            "variables": {"zone": zone, "since": since, "until": until, "limit": PAGE}})
    if d.get("errors"):
        raise RuntimeError("; ".join(str(e.get("message", e)) for e in d["errors"])[:500])
    zs = ((d.get("data") or {}).get("viewer") or {}).get("zones") or []
    return (zs[0].get("firewallEventsAdaptive") or []) if zs else []


def key(e: dict) -> str:
    return "|".join(str(e.get(k, "")) for k in ("datetime", "rayName", "ruleId", "source", "action", "matchIndex"))


def event_line(e: dict, zone: dict) -> str:
    """One Wazuh event. `srcip` at the top level is the field Wazuh and the platform read the address from."""
    cf = {k: v for k, v in e.items() if v not in (None, "")}
    cf["zone"], cf["zone_id"] = zone["name"], zone["id"]
    return json.dumps({"integration": "cloudflare", "srcip": e.get("clientIP") or "", "cloudflare": cf},
                      ensure_ascii=False, separators=(",", ":"))


def write(lines: list[str]) -> None:
    os.makedirs(os.path.dirname(FEED), mode=0o750, exist_ok=True)
    if os.path.exists(FEED) and os.path.getsize(FEED) > ROTATE:
        os.replace(FEED, FEED + ".1")
    with open(FEED, "a", encoding="utf-8") as f:
        for ln in lines:
            f.write(ln.replace("\n", " ") + "\n")
        f.flush()
        os.fsync(f.fileno())


def load_state() -> dict:
    try:
        return json.load(open(STATE_FILE))
    except (OSError, ValueError):
        return {"zones": {}}


def save_state(st: dict) -> None:
    tmp = STATE_FILE + ".new"
    with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
        json.dump(st, f)
    os.replace(tmp, STATE_FILE)


def poll_zone(tok: str, zone: dict, zs: dict, now: datetime, fields: list[str]) -> tuple[int, str | None]:
    """New events for one zone -> the feed file. Returns (written, problem). zs is updated in place."""
    cursor = parse(zs["cursor"]) if zs.get("cursor") else now - timedelta(seconds=FIRST_BACK)
    oldest = now - timedelta(seconds=MAX_BACK)
    note = None
    if cursor < oldest:
        note = f"{zone['name']}: no poll since {iso(cursor)} - events before {iso(oldest)} were not fetched"
        cursor = oldest
    seen = set(zs.get("seen") or [])
    until = iso(now)
    since = iso(cursor - timedelta(seconds=OVERLAP))
    written = 0
    for _ in range(MAX_PAGES):
        try:
            rows = query(tok, zone["id"], since, until, fields[0])
        except RuntimeError as e:
            if fields[0] != SAFE and ("field" in str(e).lower() or "unknown" in str(e).lower()):
                log(f"{zone['name']}: Cloudflare refused a field ({e}) - asking for the basic set from now on")
                fields[0] = SAFE
                continue
            raise
        new = [r for r in rows if key(r) not in seen]
        if new:
            write([event_line(r, zone) for r in new])
            written += len(new)
            seen.update(key(r) for r in new)
        if rows:
            latest = max(parse(r["datetime"]) for r in rows if r.get("datetime"))
            cursor = max(cursor, latest)
        if len(rows) < PAGE:
            break
        since = iso(cursor)            # a full page: ask again from the newest event seen (keys skip repeats)
    else:
        note = f"{zone['name']}: more than {PAGE * MAX_PAGES} events this minute - catching up over the next runs"
        zs["cursor"] = iso(cursor)     # resume from the newest event written, not from now
        zs["seen"] = sorted(seen, key=lambda k: k.split("|", 1)[0])[-KEEP_SEEN:]
        return written, note
    # Everything up to `until` was asked for. The next run asks again from OVERLAP before it, which is what
    # catches an event Cloudflare publishes late; the keys skip the ones already written.
    zs["cursor"] = until
    zs["seen"] = sorted(seen, key=lambda k: k.split("|", 1)[0])[-KEEP_SEEN:]
    return written, note


def main() -> int:
    tok = token()
    if "--test" in sys.argv:
        zl = zones(tok)
        if not zl:
            log("the token works but sees NO zones - give it Zone -> Zone -> Read (and Zone -> Analytics -> Read) on the zones")
            return 1
        now = datetime.now(timezone.utc)
        for z in zl:
            rows = query(tok, z["id"], iso(now - timedelta(hours=1)), iso(now), SAFE)
            log(f"ok {z['name']} ({z['id']}): {len(rows)} security event(s) in the last hour")
        return 0
    st = load_state()
    st.setdefault("zones", {})
    now = datetime.now(timezone.utc) - timedelta(seconds=30)
    fields = [st.get("fields") or FULL]
    total, problems = 0, []
    for z in zones(tok):
        zs = st["zones"].setdefault(z["id"], {})
        try:
            n, note = poll_zone(tok, z, zs, now, fields)
            total += n
            if note:
                problems.append(note)
        except (RuntimeError, OSError, ValueError) as e:
            problems.append(f"{z['name']}: {e}")
    st["fields"], st["last_run"], st["last_written"] = fields[0], iso(now), total
    st["last_problem"] = "; ".join(problems)[:1000]
    save_state(st)
    for p in problems:
        log(p)
    log(f"{total} Cloudflare security event(s) written")
    return 1 if problems and not total else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except FileNotFoundError as e:
        log(f"not set up: {e.filename} is missing - run cloudflare.sh")
        sys.exit(1)
    except (RuntimeError, OSError) as e:
        log(f"Cloudflare poll failed: {e}")
        sys.exit(1)
