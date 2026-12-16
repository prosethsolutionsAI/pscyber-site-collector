#!/usr/bin/env bash
# PSCyber Site Collector - Cloudflare security events (collector 1.11.0+).
#
# Cloudflare cannot send syslog, and this collector accepts nothing from the internet. So the collector
# PULLS: every minute, outbound HTTPS 443 only, from Cloudflare's GraphQL Analytics API - each zone's
# security events (WAF managed rules, custom rules, rate limiting, L7 DDoS, bots, IP/country blocks).
# They are written to /var/log/pscyber/feeds/cloudflare.json, which the Wazuh agent already reads,
# and reach the SOC through the collector's tunnel labelled as this customer.
#
#   sudo bash cloudflare.sh                          # asks for the API token, tests it, starts pulling
#   sudo PSCYBER_CF_ZONES='example.com,shop.example.com' bash cloudflare.sh   # only these zones
#   sudo PSCYBER_CF_REMOVE=1 bash cloudflare.sh      # stop, and delete the token from this box
#
# The token: Cloudflare dashboard -> My Profile -> API Tokens -> Create Token -> Custom token, with
#   Zone -> Analytics -> Read   and   Zone -> Zone -> Read,   Zone Resources: the customer's zones.
# READ-ONLY: it cannot change anything at Cloudflare. It is ASKED for (typing hidden) and kept only on
# this machine (/etc/pscyber-collector/cloudflare.token, root, 0600) - never on a command line, never in
# the platform. Everything is tested against Cloudflare BEFORE anything on this box changes.
set -uo pipefail

ZONES="${PSCYBER_CF_ZONES:-}"
REMOVE="${PSCYBER_CF_REMOVE:-0}"
ETC=/etc/pscyber-collector
OPT=/opt/pscyber-collector
TOKEN_FILE="$ETC/cloudflare.token"
CONF_FILE="$ETC/cloudflare.json"

say()  { printf '\n\033[1m==> %s\033[0m\n' "$*"; }
ok()   { printf '    \033[32mok\033[0m %s\n' "$*"; }
warn() { printf '    \033[33m!!\033[0m %s\n' "$*"; }
die()  { printf '\n\033[31mERROR:\033[0m %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || die "run as root: sudo bash cloudflare.sh"
[ -d "$ETC" ] || die "this is not a PSCyber site collector ($ETC missing) - run it on the customer's collector"
[ -f "$OPT/cloudflare.py" ] || die "$OPT/cloudflare.py is missing - update the collector first (Site collectors -> Update), then run this again"
command -v python3 >/dev/null || die "python3 is needed (the collector installer puts it there)"
grep -q 'PSCYBER-FEEDS' /var/ossec/etc/ossec.conf 2>/dev/null \
  || warn "the Wazuh agent is not reading /var/log/pscyber/feeds yet - press Update on the collector so it does"

# ------------------------------------------------------------------ remove
if [ "$REMOVE" = 1 ]; then
  say "stopping the Cloudflare pull"
  systemctl disable --now pscyber-cloudflare.timer >/dev/null 2>&1
  rm -f /etc/systemd/system/pscyber-cloudflare.timer /etc/systemd/system/pscyber-cloudflare.service
  systemctl daemon-reload
  rm -f "$TOKEN_FILE" "$CONF_FILE" "$ETC/cloudflare-state.json"
  ok "removed - nothing is pulled from Cloudflare any more, and the token is deleted from this box"
  echo "    (also delete the API token in the Cloudflare dashboard -> My Profile -> API Tokens, if nothing else uses it)"
  exit 0
fi

# ------------------------------------------------------------------ the token, then test it before changing anything
say "checking this collector can reach Cloudflare (outbound HTTPS 443)"
curl -s -o /dev/null --max-time 15 https://api.cloudflare.com/ && ok "api.cloudflare.com reachable" \
  || die "cannot reach https://api.cloudflare.com - allow the collector OUTBOUND TCP 443 to api.cloudflare.com"

read -r -s -p "  Cloudflare API token (read-only: Zone Analytics Read + Zone Read - typing is hidden): " TOKEN </dev/tty
echo
[ -n "$TOKEN" ] || die "no token given"
case "$TOKEN" in *[[:space:]]*) die "the token has a space in it - paste the token VALUE only" ;; esac

WORK=$(mktemp -d) || die "mktemp failed"
chmod 700 "$WORK"
trap 'rm -rf "$WORK"' EXIT
( umask 077; printf '%s' "$TOKEN" > "$WORK/token" )

say "testing the token (it must be able to list the zones and read their security events)"
python3 - "$WORK/token" "$ZONES" "$WORK/zones.json" <<'PY' || exit 1
import json, sys, urllib.error, urllib.request
tok, want, out = open(sys.argv[1]).read().strip(), [z.strip().lower() for z in sys.argv[2].split(",") if z.strip()], sys.argv[3]
def call(url, body=None):
    req = urllib.request.Request(url, data=json.dumps(body).encode() if body else None, method="POST" if body else "GET",
                                 headers={"Authorization": f"Bearer {tok}", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        try:
            d = json.loads(e.read().decode())
            msg = "; ".join(x.get("message", "") for x in d.get("errors") or []) or e.reason
        except ValueError:
            msg = e.reason
        hint = " -> the token is wrong or was deleted: paste the token VALUE (shown once when it was created)" if e.code in (400, 401) else \
               " -> the token may not do this: it needs Zone -> Zone -> Read and Zone -> Analytics -> Read" if e.code == 403 else ""
        sys.exit(f"\n\033[31mERROR:\033[0m Cloudflare refused (HTTP {e.code}): {msg}{hint}")
v = call("https://api.cloudflare.com/client/v4/user/tokens/verify")
if (v.get("result") or {}).get("status") != "active":
    sys.exit(f"\n\033[31mERROR:\033[0m the token is not active ({(v.get('result') or {}).get('status')}) - check it in My Profile -> API Tokens")
zones, page = [], 1
while page <= 20:
    d = call(f"https://api.cloudflare.com/client/v4/zones?per_page=50&page={page}")
    zones += [{"id": z["id"], "name": z["name"]} for z in d.get("result") or []]
    if page >= int((d.get("result_info") or {}).get("total_pages") or 1):
        break
    page += 1
if not zones:
    sys.exit("\n\033[31mERROR:\033[0m the token works but sees NO zones - set Zone Resources to the customer's zones, with Zone -> Zone -> Read")
if want:
    missing = [w for w in want if w not in {z["name"].lower() for z in zones}]
    if missing:
        sys.exit(f"\n\033[31mERROR:\033[0m the token cannot see {', '.join(missing)} - it sees: {', '.join(z['name'] for z in zones)}")
    zones = [z for z in zones if z["name"].lower() in want]
q = """query($zone: string, $since: Time, $until: Time) { viewer { zones(filter: {zoneTag: $zone}) {
  firewallEventsAdaptive(filter: {datetime_geq: $since, datetime_leq: $until}, limit: 5, orderBy: [datetime_DESC]) { action source datetime } } } }"""
from datetime import datetime, timedelta, timezone
now = datetime.now(timezone.utc)
for z in zones:
    d = call("https://api.cloudflare.com/client/v4/graphql",
             {"query": q, "variables": {"zone": z["id"], "since": (now - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                        "until": now.strftime("%Y-%m-%dT%H:%M:%SZ")}})
    if d.get("errors"):
        msg = "; ".join(str(e.get("message", e)) for e in d["errors"])
        sys.exit(f"\n\033[31mERROR:\033[0m cannot read {z['name']}'s security events: {msg}\n"
                 "       The token needs Zone -> Analytics -> Read on this zone. Nothing on this collector was changed.")
    n = len(((d.get("data") or {}).get("viewer") or {}).get("zones", [{}])[0].get("firewallEventsAdaptive") or [])
    print(f"    \033[32mok\033[0m {z['name']}: security events readable ({n}{'+' if n == 5 else ''} in the last hour)")
json.dump({"zones": zones if want else []}, open(out, "w"))
PY

# ------------------------------------------------------------------ store, and pull every minute
say "storing the token and starting the pull"
install -m 600 -o root -g root "$WORK/token" "$TOKEN_FILE" || die "cannot write $TOKEN_FILE"
unset TOKEN
install -m 600 -o root -g root "$WORK/zones.json" "$CONF_FILE" || die "cannot write $CONF_FILE"
ok "token stored in $TOKEN_FILE (root only)"
[ -n "$ZONES" ] && ok "only these zones: $ZONES" || ok "every zone the token can see (new zones are picked up by themselves)"

cat > /etc/systemd/system/pscyber-cloudflare.service <<EOF
[Unit]
Description=PSCyber collector - pull Cloudflare security events
After=network-online.target
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 $OPT/cloudflare.py
TimeoutStartSec=300
EOF
cat > /etc/systemd/system/pscyber-cloudflare.timer <<'EOF'
[Unit]
Description=PSCyber collector - pull Cloudflare security events every minute
[Timer]
OnBootSec=60
OnUnitActiveSec=60
AccuracySec=10s
[Install]
WantedBy=timers.target
EOF
systemctl daemon-reload
systemctl enable --now pscyber-cloudflare.timer >/dev/null 2>&1 || die "could not start pscyber-cloudflare.timer"
systemctl start pscyber-cloudflare.service
if systemctl is-failed --quiet pscyber-cloudflare.service; then
  warn "the first pull failed:"
  journalctl -u pscyber-cloudflare.service -n 10 --no-pager -o cat | sed 's/^/      /'
else
  ok "first pull done: $(journalctl -u pscyber-cloudflare.service -n 1 --no-pager -o cat)"
fi

say "done"
echo "    Every minute this collector pulls new Cloudflare security events and sends them to the SOC."
echo "    Only NEW events are collected from now on - nothing older is pulled."
echo "    Status: journalctl -u pscyber-cloudflare -n 20     Stop: sudo PSCYBER_CF_REMOVE=1 bash cloudflare.sh"
