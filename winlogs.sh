#!/usr/bin/env bash
# PSCyber Site Collector - Windows event logs WITHOUT an agent on the Windows server (collector 1.12.0+).
#
# Every minute the collector reads the Windows server's new event-log records (Security, System, PowerShell,
# Defender, Sysmon if installed, Task Scheduler). Nothing is installed on the server. The events reach the SOC as
# genuine Windows events, so Wazuh's Windows rules apply as with an agent. Two ways to read them:
#
#   PSCYBER_WIN_METHOD=rpc   READ-ONLY, no WinRM (1.17.0+, recommended): the Event Log service's own remote protocol
#                            (what Event Viewer uses), as an account ONLY in "Event Log Readers". Windows refuses that
#                            account everything but reading logs. Server firewall: the built-in rule group
#                            "Remote Event Log Management", allowed FROM THE COLLECTOR only (TCP 135 + the RPC port).
#   PSCYBER_WIN_METHOD=winrm (the default, as before): WinRM + wevtutil, as an account in "Event Log Readers" AND
#                            "Remote Management Users" (a WinRM login is a remote shell). TCP 5985 from the collector.
#
#   sudo PSCYBER_WIN_METHOD=rpc PSCYBER_WIN_HOST=192.168.10.20 PSCYBER_WIN_USER='CORP\svc-pscyber' bash winlogs.sh
#   sudo PSCYBER_WIN_HOST=192.168.10.20 PSCYBER_WIN_REMOVE=1 bash winlogs.sh                    # stop pulling it
#   sudo PSCYBER_WIN_LIST=1 bash winlogs.sh                                                      # what is set up
#   optional: PSCYBER_WIN_PORT=5986 (WinRM over HTTPS)   PSCYBER_WIN_CHANNELS='Security,System'
#
# The password is ASKED for (typing hidden) and kept only on this collector (root, 0600) - never on a command line.
# Everything is tested against the server BEFORE anything on this box changes.
set -uo pipefail

HOST="${PSCYBER_WIN_HOST:-}"
USER_NAME="${PSCYBER_WIN_USER:-}"
PORT="${PSCYBER_WIN_PORT:-5985}"
METHOD="${PSCYBER_WIN_METHOD:-winrm}"
CHANNELS="${PSCYBER_WIN_CHANNELS:-}"
REMOVE="${PSCYBER_WIN_REMOVE:-0}"
LIST="${PSCYBER_WIN_LIST:-0}"
ETC=/etc/pscyber-collector
OPT=/opt/pscyber-collector
DIR="$ETC/winlogs"

say()  { printf '\n\033[1m==> %s\033[0m\n' "$*"; }
ok()   { printf '    \033[32mok\033[0m %s\n' "$*"; }
warn() { printf '    \033[33m!!\033[0m %s\n' "$*"; }
die()  { printf '\n\033[31mERROR:\033[0m %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || die "run as root: sudo bash winlogs.sh"
[ -d "$ETC" ] || die "this is not a PSCyber site collector ($ETC missing) - run it on the customer's collector"
[ -f "$OPT/winlogs.py" ] || die "$OPT/winlogs.py is missing - update the collector first (Site collectors -> Update), then run this again"

stop_timer_if_empty() {
  if ! ls "$DIR"/*.json >/dev/null 2>&1; then
    systemctl disable --now pscyber-winlogs.timer >/dev/null 2>&1
    rm -f /etc/systemd/system/pscyber-winlogs.timer /etc/systemd/system/pscyber-winlogs.service
    systemctl daemon-reload
    ok "no Windows servers left - the pull is stopped"
  fi
}

# ------------------------------------------------------------------ list
if [ "$LIST" = 1 ]; then
  say "Windows servers pulled without an agent"
  ls "$DIR"/*.json >/dev/null 2>&1 || { echo "    none"; exit 0; }
  python3 - "$DIR" "$ETC/winlogs-state.json" <<'PY'
import json, os, sys
d, sf = sys.argv[1], sys.argv[2]
try: st = json.load(open(sf)).get("hosts", {})
except (OSError, ValueError): st = {}
for n in sorted(os.listdir(d)):
    if n.endswith(".json"):
        c = json.load(open(os.path.join(d, n))); s = st.get(c["host"], {})
        m = "read-only" if c.get("method") == "rpc" else "WinRM"
        print(f"    {c['host']:<22} {m:<9} user {c['user']:<28} last ok {s.get('last_ok', '-'):<22} sent {s.get('sent', 0)}"
              + (f"\n        problem: {s['last_problem']}" if s.get("last_problem") else ""))
PY
  exit 0
fi

# ------------------------------------------------------------------ host name check (it becomes a file name)
[ -n "$HOST" ] || die "say which server: PSCYBER_WIN_HOST=<its IP address or DNS name>"
[[ "$HOST" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]{0,250}[A-Za-z0-9])?$ ]] || die "'$HOST' is not an IP address or a host name"
[[ "$PORT" =~ ^(5985|5986)$ ]] || die "PSCYBER_WIN_PORT must be 5985 (HTTP) or 5986 (HTTPS)"
[[ "$METHOD" =~ ^(rpc|winrm)$ ]] || die "PSCYBER_WIN_METHOD must be rpc (read-only, no WinRM) or winrm"

# ------------------------------------------------------------------ remove
if [ "$REMOVE" = 1 ]; then
  say "stopping the pull from $HOST"
  rm -f "$DIR/$HOST.json" "$DIR/$HOST.secret"
  python3 - "$ETC/winlogs-state.json" "$HOST" <<'PY'
import json, sys
try:
    st = json.load(open(sys.argv[1])); st.get("hosts", {}).pop(sys.argv[2], None); json.dump(st, open(sys.argv[1], "w"))
except (OSError, ValueError):
    pass
PY
  ok "removed - nothing is pulled from $HOST any more, and its password is deleted from this box"
  stop_timer_if_empty
  exit 0
fi

[ -n "$USER_NAME" ] || die "say which account: PSCYBER_WIN_USER='DOMAIN\\user' (or 'user' for a local account)"
[[ "$USER_NAME" =~ ^[A-Za-z0-9._@\\\ -]{1,104}$ ]] || die "'$USER_NAME' is not an account name"

# ------------------------------------------------------------------ the library each method needs
rpc_lib() {
  python3 - <<'PY' >/dev/null 2>&1
import glob, sys
sys.path += glob.glob("/opt/pscyber-collector/rpc-venv/lib/python3*/site-packages")
from impacket.dcerpc.v5 import even6  # noqa: F401
PY
}
if [ "$METHOD" = rpc ]; then
  # impacket speaks the Event Log service's RPC protocol. Installed only here, only for this method: the distribution's
  # package where there is one, else the pinned prebuilt release in its own folder (nothing else on the box changes).
  if ! rpc_lib; then
    say "installing the RPC library for the read-only method (impacket - this is the only change made before the test)"
    if command -v apt-get >/dev/null 2>&1; then
      DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3-impacket </dev/null >/dev/null 2>&1 || true
    fi
    if ! rpc_lib; then
      python3 -m venv /opt/pscyber-collector/rpc-venv >/dev/null 2>&1 \
        && /opt/pscyber-collector/rpc-venv/bin/pip install -q --only-binary :all: "impacket==0.13.1" </dev/null >/dev/null 2>&1 || true
    fi
    rpc_lib || die "could not install impacket (python3-impacket, or pip in /opt/pscyber-collector/rpc-venv) - the collector needs internet access to the package mirrors once"
    ok "impacket installed"
  fi
else
  python3 -c 'import winrm' 2>/dev/null || die "pywinrm is missing - update the collector first (Site collectors -> Update)"
fi

# ------------------------------------------------------------------ test before changing anything else
if [ "$METHOD" = rpc ]; then
  say "checking this collector can reach $HOST's RPC endpoint mapper (TCP 135)"
  timeout 5 bash -c "</dev/tcp/$HOST/135" 2>/dev/null && ok "$HOST:135 answers" \
    || die "cannot reach $HOST on TCP 135 - on the server enable the firewall rule group 'Remote Event Log Management' for THIS COLLECTOR's address"
else
  say "checking this collector can reach $HOST on WinRM (TCP $PORT)"
  timeout 5 bash -c "</dev/tcp/$HOST/$PORT" 2>/dev/null && ok "$HOST:$PORT answers" \
    || die "cannot reach $HOST on TCP $PORT - on the server run 'Enable-PSRemoting -Force' and allow TCP $PORT FROM THIS COLLECTOR in its firewall"
fi

read -r -s -p "  Password for $USER_NAME (typing is hidden): " PW </dev/tty
echo
[ -n "$PW" ] || die "no password given"

WORK=$(mktemp -d) || die "mktemp failed"
chmod 700 "$WORK"
trap 'rm -rf "$WORK"' EXIT
( umask 077; printf '%s' "$PW" > "$WORK/secret" )
unset PW
python3 - "$HOST" "$USER_NAME" "$PORT" "$CHANNELS" "$WORK/conf.json" "$METHOD" <<'PY' || exit 1
import json, sys
host, user, port, chans, out, method = sys.argv[1:7]
c = {"host": host, "user": user, "method": "rpc"} if method == "rpc" else \
    {"host": host, "user": user, "port": int(port), "transport": "ntlm"}
if chans.strip():
    c["channels"] = [x.strip() for x in chans.split(",") if x.strip()]
json.dump(c, open(out, "w"))
PY

say "logging in to $HOST and reading its event logs (nothing is sent yet)"
python3 "$OPT/winlogs.py" --test "$WORK/conf.json" "$WORK/secret" 2>&1 | sed -E 's/^Traceback.*$//' | grep -v '^\s*File ' | tail -n 12
rc=${PIPESTATUS[0]}
if [ "$rc" != 0 ]; then
  echo
  echo "    The login or the log reading failed - nothing on this collector was changed. Check:"
  echo "      - the password, and that the account exists on $HOST (or in its domain)"
  if [ "$METHOD" = rpc ]; then
    echo "      - the account is in the server's 'Event Log Readers' group (on a domain controller: the domain's)"
    echo "      - the server's firewall rule group 'Remote Event Log Management' is enabled for this collector"
    echo "        (TCP 135 alone is not enough - the rule also opens the Event Log service's own RPC port)"
  else
    echo "      - the account is in the server's local groups 'Event Log Readers' and 'Remote Management Users'"
    echo "      - WinRM allows it:  winrm get winrm/config/service  (Auth Negotiate = true)"
  fi
  exit 1
fi

# ------------------------------------------------------------------ store, and pull every minute
say "storing and starting the pull"
install -d -m 700 -o root -g root "$DIR"
install -m 600 -o root -g root "$WORK/conf.json" "$DIR/$HOST.json" || die "cannot write $DIR/$HOST.json"
install -m 600 -o root -g root "$WORK/secret" "$DIR/$HOST.secret" || die "cannot write $DIR/$HOST.secret"
ok "$HOST set up (password kept in $DIR/$HOST.secret, root only)"

cat > /etc/systemd/system/pscyber-winlogs.service <<EOF
[Unit]
Description=PSCyber collector - pull Windows event logs (read-only RPC or WinRM; no agent on the servers)
After=network-online.target wazuh-agent.service
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 $OPT/winlogs.py
TimeoutStartSec=300
EOF
cat > /etc/systemd/system/pscyber-winlogs.timer <<'EOF'
[Unit]
Description=PSCyber collector - pull Windows event logs every minute
[Timer]
OnBootSec=60
OnUnitActiveSec=60
AccuracySec=10s
[Install]
WantedBy=timers.target
EOF
systemctl daemon-reload
systemctl enable --now pscyber-winlogs.timer >/dev/null 2>&1 || die "could not start pscyber-winlogs.timer"
systemctl start pscyber-winlogs.service
if systemctl is-failed --quiet pscyber-winlogs.service; then
  warn "the first pull failed:"
  journalctl -u pscyber-winlogs.service -n 10 --no-pager -o cat | sed 's/^/      /'
else
  ok "first pull: $(journalctl -u pscyber-winlogs.service -n 5 --no-pager -o cat | grep -F "$HOST" | tail -n 1)"
fi

say "done"
echo "    Every minute this collector reads $HOST's new Windows events and sends them to the SOC."
echo "    Only NEW events are collected (the first pull reaches back 5 minutes)."
echo "    Status: sudo PSCYBER_WIN_LIST=1 bash winlogs.sh      Stop: sudo PSCYBER_WIN_HOST=$HOST PSCYBER_WIN_REMOVE=1 bash winlogs.sh"
