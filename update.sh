#!/usr/bin/env bash
# PSCyber Site Collector - update (and the software half of the install).
#
# Refreshes the collector's own software from the platform it is enrolled with:
# the heartbeat, the responder (site worker), the pscyber-collector command and
# the self-update helper. It never touches the enrolment, the certificates or the
# tunnel. The Wazuh agent's configuration only ONCE (1.2.3: reading the cloud-feed files);
# from 1.10.0 it also makes sure the agent starts at boot and is running - a running agent is
# never restarted. Safe to run at any time, as often as you like.
#
# A collector older than 1.1.1 has to be updated by hand ONCE:
#   curl -sk https://<platform>/collector/update.sh -o update.sh && sudo bash update.sh
# From 1.1.1 on: the Update button on the platform's Collectors page, or
#   sudo pscyber-collector update
set -uo pipefail

ETC=/etc/pscyber-collector
OPT=/opt/pscyber-collector

say()  { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
ok()   { printf '\033[1;32m ok\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m !!\033[0m %s\n' "$*"; }
die()  { printf '\033[1;31mERR\033[0m %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "run as root: sudo bash update.sh"
[ -f "$ETC/config.json" ] || die "this box is not an enrolled collector - run install.sh first"

# Two updates at once would race over the same files and services.
exec 9>/run/pscyber-collector-update.lock
flock -n 9 || die "another update is already running on this box"

PLATFORM="${PSCYBER_PLATFORM:-$(cat "$ETC/platform_url" 2>/dev/null)}"
PLATFORM="${PLATFORM%/}"
[ -n "$PLATFORM" ] || die "no platform address in $ETC/platform_url"

# Fetch from the platform PINNED to the certificate saved at install: this code
# runs as root, so it must come from the platform this box enrolled with and
# nowhere else. (-k only drops the name check - a public collector reaches the
# platform through a NAT address that is not in its certificate; the pin is the check.)
CURL=(curl -sf --max-time 60 -k)
if [ -s "$ETC/platform.pem" ]; then
  PIN=$(openssl x509 -in "$ETC/platform.pem" -pubkey -noout 2>/dev/null | openssl pkey -pubin -outform der 2>/dev/null | openssl dgst -sha256 -binary | base64)
  if [ -n "$PIN" ]; then CURL+=(--pinnedpubkey "sha256//$PIN"); else warn "could not read the pinned certificate - fetching unpinned"; fi
else
  warn "no pinned platform certificate on this box - fetching unpinned"
fi

# Or (1.2.4+) the platform's PUBLIC certificate for its name (Certificates page) - verified by the
# system's trusted CAs AND the hostname (no -k), the same rule the heartbeat follows. Never unverified.
fetch() { "${CURL[@]}" "$1" -o "$2" || curl -sf --max-time 60 "$1" -o "$2"; }

say "fetching the collector software from $PLATFORM"
STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"' EXIT
for f in heartbeat.py responder.py snmp_poller.py snmp_traps.py synthetic.py tunnel.py cloudflare.py winlogs.py binxml.py logguard.py lockdown.sh VERSION; do
  fetch "$PLATFORM/collector/files/$f" "$STAGE/$f" \
    || die "cannot fetch $f (platform unreachable, or its certificate matches neither the one pinned at install nor a trusted CA)"
  [ -s "$STAGE/$f" ] || die "$f came back empty - nothing changed"
done
python3 -m py_compile "$STAGE/heartbeat.py" "$STAGE/responder.py" "$STAGE/snmp_poller.py" "$STAGE/snmp_traps.py" "$STAGE/synthetic.py" "$STAGE/tunnel.py" "$STAGE/cloudflare.py" "$STAGE/winlogs.py" "$STAGE/binxml.py" "$STAGE/logguard.py" 2>/dev/null \
  || die "the downloaded code does not compile - nothing changed"
bash -n "$STAGE/lockdown.sh" 2>/dev/null || die "the downloaded lockdown helper does not parse - nothing changed"
NEW=$(tr -d '[:space:]' < "$STAGE/VERSION")
OLD=$(tr -d '[:space:]' < "$OPT/VERSION" 2>/dev/null || true)
ok "fetched ${NEW} (this box had ${OLD:-nothing})"

# ------------------------------------------------------------------ package installs
# Bounded and hands-off. A collector often sits on a box that matters (a Wazuh manager,
# a site server): a package install must never restart its services - Ubuntu's
# needrestart does exactly that when nobody is at a prompt - and must never wait for
# ever on a mirror the box cannot reach (1.2.0's Ansible install sat silently for longer
# than the platform's 8-minute update window on a firewalled manager).
export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l NEEDRESTART_SUSPEND=1
NET_OPTS=(-o Acquire::http::Timeout=20 -o Acquire::https::Timeout=20 -o Acquire::Retries=1)
# keep a changed config file as it is, never ask (dpkg would otherwise prompt about it)
DPKG_OPTS=(-o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold)
# </dev/null on every package step: nothing may read the terminal. Under `timeout` a command that does
# is STOPPED by the kernel (SIGTTIN) and the install hangs for ever holding the update lock - seen live
# 2026-10-31 on PSB-MDR-PROSETH: stuck 2 days in apt-get, the heartbeat never installed. -k: a step that
# ignores the polite stop is killed 10 s later.
pkg_install() {  # pkg_install <seconds> <package...> - best effort, never longer than that
  local limit=$1; shift
  if command -v apt-get >/dev/null; then
    timeout -k 10 "$limit" apt-get install -y -qq -o DPkg::Lock::Timeout=120 "${DPKG_OPTS[@]}" "${NET_OPTS[@]}" "$@" </dev/null >/dev/null 2>&1 && return 0
    say "  refreshing the package lists first (this box's mirrors may be slow)"
    timeout -k 10 "$limit" apt-get update -qq "${NET_OPTS[@]}" </dev/null >/dev/null 2>&1
    timeout -k 10 "$limit" apt-get install -y -qq -o DPkg::Lock::Timeout=120 "${DPKG_OPTS[@]}" "${NET_OPTS[@]}" "$@" </dev/null >/dev/null 2>&1
  else
    local pm; pm=$(command -v dnf || command -v yum)
    timeout -k 10 "$limit" "$pm" -y -q install "$@" </dev/null >/dev/null 2>&1
  fi
}

# ------------------------------------------------------------------ libraries
# paramiko reaches Linux hosts and network devices over SSH; pywinrm reaches
# Windows hosts (and domain controllers) over WinRM.
need=()
python3 -c 'import paramiko' 2>/dev/null || need+=(paramiko)
python3 -c 'import winrm' 2>/dev/null || need+=(winrm)
if [ ${#need[@]} -gt 0 ]; then
  say "installing Python libraries: ${need[*]}"
  if command -v apt-get >/dev/null; then
    pkgs=(); for n in "${need[@]}"; do pkgs+=("python3-$n"); done
    pkg_install 300 "${pkgs[@]}"
  else
    PM=$(command -v dnf || command -v yum)
    command -v pip3 >/dev/null || timeout -k 10 300 "$PM" -y -q install python3-pip </dev/null >/dev/null 2>&1
    if [[ " ${need[*]} " == *" paramiko "* ]]; then
      # RHEL 9 ships no python3-paramiko (only EPEL does) - seen on PSB-MDR-JACCS, 2026-11-30. Try the
      # distribution first, then a released, pinned paramiko as prebuilt wheels (proven on RHEL 9.7 /
      # Python 3.9: paramiko, cryptography, bcrypt, pynacl all resolve as manylinux wheels).
      timeout -k 10 300 "$PM" -y -q install python3-paramiko </dev/null >/dev/null 2>&1
      python3 -c 'import paramiko' 2>/dev/null \
        || timeout -k 10 300 pip3 install -q --only-binary :all: "paramiko==3.5.1" </dev/null >/dev/null 2>&1
    fi
    if [[ " ${need[*]} " == *" winrm "* ]]; then
      # a released, pinned pywinrm as a prebuilt wheel - no setup script runs as root
      timeout -k 10 300 pip3 install -q --only-binary :all: "pywinrm==0.5.0" </dev/null >/dev/null 2>&1
    fi
  fi
  python3 -c 'import paramiko' 2>/dev/null || warn "paramiko is missing - SSH hosts (Linux, network devices) cannot be reached"
  python3 -c 'import winrm' 2>/dev/null || warn "pywinrm is missing - Windows hosts cannot be reached"
fi

# ------------------------------------------------------------------ SNMP (1.3.0+ polling, 1.3.1+ own trap receiver)
# net-snmp's own tools do the polling (snmpget / snmpbulkwalk). Traps: the responder receives them
# itself on UDP 162 (snmp_traps.py) - snmptrapd on Ubuntu 26.04 takes trap packets in and processes
# none (seen live, every configuration). It is switched off - service AND socket - so the port is free;
# the same trap log is written, so the Wazuh agent reads traps exactly as before.
if ! command -v snmpbulkwalk >/dev/null; then
  say "installing the SNMP tools (net-snmp)"
  if command -v apt-get >/dev/null; then pkg_install 300 snmp; else pkg_install 300 net-snmp-utils; fi
  command -v snmpbulkwalk >/dev/null || warn "net-snmp tools missing - SNMP polling cannot run (traps still do)"
fi
# ------------------------------------------------------------------ synthetic tests (1.4.0+, synthetic.py)
# ping, dig and traceroute - the standard tools the tests use (a web or TCP test needs none of them).
missing=()
command -v ping >/dev/null || missing+=(iputils-ping)
command -v dig >/dev/null || missing+=(dnsutils)
command -v traceroute >/dev/null || missing+=(traceroute)
if [ ${#missing[@]} -gt 0 ]; then
  say "installing the synthetic test tools: ${missing[*]}"
  if command -v apt-get >/dev/null; then pkg_install 300 "${missing[@]}"; else pkg_install 300 iputils bind-utils traceroute; fi
  for x in ping dig traceroute; do command -v $x >/dev/null || warn "$x missing - those synthetic tests report it instead of running"; done
fi

if systemctl list-unit-files 'snmptrapd*' --no-legend 2>/dev/null | grep -q snmptrapd; then
  systemctl disable --now snmptrapd.socket snmptrapd.service >/dev/null 2>&1
  systemctl mask snmptrapd.socket snmptrapd.service >/dev/null 2>&1
  ok "snmptrapd switched off - this collector receives SNMP traps itself (UDP 162)"
fi
touch /var/log/pscyber/snmptraps.log 2>/dev/null && chmod 640 /var/log/pscyber/snmptraps.log

# ------------------------------------------------------------------ log rotation (1.3.3+)
# The per-device syslog files and the trap log are only this box's relay copy - the Wazuh agent
# has already shipped every line to the SOC. They were never rotated: a busy FortiGate wrote 3 GB a
# day into one file (142 GB found). Daily or at 1 GB, three kept, compressed. rsyslog reopens its
# files on HUP; the Wazuh agent follows a rotated file by itself.
# `su` names who owns the files: Ubuntu/Debian's rsyslog runs as `syslog`; RHEL has no such user (its
# rsyslog runs as root), and `su syslog syslog` there makes logrotate reject the whole rule.
if id syslog >/dev/null 2>&1; then ROT_SU="syslog syslog"; else ROT_SU="root root"; fi
sed "s|@ROT_SU@|$ROT_SU|" > /etc/logrotate.d/pscyber-collector <<'EOF'
/var/log/pscyber/syslog/*.log /var/log/pscyber/snmptraps.log {
    su @ROT_SU@
    daily
    maxsize 1G
    rotate 3
    compress
    delaycompress
    missingok
    notifempty
    sharedscripts
    postrotate
        systemctl kill -s HUP rsyslog.service >/dev/null 2>&1 || true
    endscript
}
EOF
# logrotate checks once a day by default; at 3 GB/day that lets a file reach 3 GB. Hourly keeps it near 1 GB.
if [ -d /etc/systemd/system ] && systemctl list-unit-files logrotate.timer --no-legend 2>/dev/null | grep -q logrotate; then
  mkdir -p /etc/systemd/system/logrotate.timer.d
  printf '[Timer]\nOnCalendar=\nOnCalendar=hourly\nAccuracySec=1m\n' > /etc/systemd/system/logrotate.timer.d/pscyber.conf
  systemctl daemon-reload; systemctl restart logrotate.timer >/dev/null 2>&1
fi
# A file that grew huge before rotation existed is SET ASIDE, never deleted here: compressing it in
# place could take hours of CPU on a box that matters. Its lines already reached the SOC; delete it
# when the customer agrees (shown below and by `pscyber-collector status`).
moved=0
for f in /var/log/pscyber/syslog/*.log; do
  [ -f "$f" ] || continue
  if [ "$(stat -c %s "$f")" -gt $((5 * 1024 * 1024 * 1024)) ]; then
    mv "$f" "$f.backlog" && moved=1 && warn "$(basename "$f") was $(du -h "$f.backlog" | cut -f1) - set aside as $f.backlog (already sent to the SOC; delete it to free the disk)"
  fi
done
[ "$moved" = 1 ] && systemctl kill -s HUP rsyslog.service >/dev/null 2>&1
logrotate --debug /etc/logrotate.d/pscyber-collector >/dev/null 2>&1 || warn "logrotate rejected the collector's rotation rule (logrotate --debug /etc/logrotate.d/pscyber-collector)"

# ------------------------------------------------------------------ a full disk loses nothing (1.13.0+)
# rsyslog used to DISCARD a line it could not write - a full disk dropped every device's logs from that moment.
# Now a failed write is retried for ever and the lines wait in memory (up to 100,000) while the log guard
# (logguard.py) makes room. Changed once, checked with rsyslogd -N1 first, put back if rsyslog refuses it.
RSYS=/etc/rsyslog.d/30-pscyber-collector.conf
if [ -f "$RSYS" ] && ! grep -q 'resumeRetryCount' "$RSYS"; then
  cp -p "$RSYS" "$RSYS.pscyber-bak"
  sed -i -e 's|template="PscyberLine" fileCreateMode="0640")|template="PscyberLine" fileCreateMode="0640" action.resumeRetryCount="-1" action.resumeInterval="10" queue.type="LinkedList" queue.size="100000")|' \
         -e 's|template="RSYSLOG_TraditionalFileFormat" fileCreateMode="0640")|template="RSYSLOG_TraditionalFileFormat" fileCreateMode="0640" action.resumeRetryCount="-1" action.resumeInterval="10" queue.type="LinkedList" queue.size="20000")|' "$RSYS"
  if grep -q 'resumeRetryCount' "$RSYS" && rsyslogd -N1 >/dev/null 2>&1 && systemctl restart rsyslog && sleep 2 && systemctl is-active --quiet rsyslog; then
    ok "rsyslog now holds device logs in memory while the disk is full, instead of dropping them"
    rm -f "$RSYS.pscyber-bak"
  else
    warn "rsyslog did not accept the hold-while-full setting - its previous configuration is back"
    cp -p "$RSYS.pscyber-bak" "$RSYS"; systemctl restart rsyslog
  fi
fi

# ------------------------------------------------------------------ cloud feeds (1.2.3+)
# FortiEDR events arrive from the platform (the responder writes them); the Wazuh agent reads them
# as JSON, labelled as this customer. Added ONCE - the only time an update touches the agent - and
# the agent is restarted only then, after its configuration is checked.
mkdir -p /var/log/pscyber/feeds && chmod 750 /var/log/pscyber/feeds
OSSEC_CONF=/var/ossec/etc/ossec.conf
if [ -f "$OSSEC_CONF" ] && ! grep -q 'PSCYBER-FEEDS' "$OSSEC_CONF"; then
  say "letting the Wazuh agent read the cloud feeds (FortiEDR) - /var/log/pscyber/feeds/*.json"
  cp -p "$OSSEC_CONF" "$OSSEC_CONF.pscyber-feeds.bak"
  cat >> "$OSSEC_CONF" <<'EOF'

<!-- PSCYBER-FEEDS - cloud-feed events from the SOC platform (FortiEDR), one JSON object per line -->
<ossec_config>
  <localfile>
    <log_format>json</log_format>
    <location>/var/log/pscyber/feeds/*.json</location>
  </localfile>
</ossec_config>
<!-- /PSCYBER-FEEDS -->
EOF
  if systemctl restart wazuh-agent && sleep 5 && systemctl is-active --quiet wazuh-agent; then
    ok "Wazuh agent reads the cloud feeds"
  else
    warn "the Wazuh agent did not start with the feeds - putting its previous configuration back"
    cp -p "$OSSEC_CONF.pscyber-feeds.bak" "$OSSEC_CONF"
    systemctl restart wazuh-agent
  fi
fi

# ------------------------------------------------------------------ software
mkdir -p "$OPT" /var/log/pscyber
for f in heartbeat.py responder.py snmp_poller.py snmp_traps.py synthetic.py tunnel.py cloudflare.py winlogs.py binxml.py logguard.py lockdown.sh VERSION; do
  install -m 644 "$STAGE/$f" "$OPT/$f.new" && mv -f "$OPT/$f.new" "$OPT/$f" || die "could not install $f"
done

# Login lockdown (1.8.0+): closes every interactive login on THIS box when an administrator
# switches it on in the platform - the heartbeat (root) runs it with on | off | status only.
# Installed with the product named; OFF until the platform says otherwise.
sed -e 's|@PRODUCT@|PSCyber SOC Agentic AI|g' -e 's|@NAME@|pscyber-collector|g' \
    -e "s|@CONTACT_FILE@|$ETC/lockdown-contact|g" "$STAGE/lockdown.sh" > /usr/local/sbin/pscyber-collector-lockdown.new \
  && chmod 755 /usr/local/sbin/pscyber-collector-lockdown.new \
  && mv -f /usr/local/sbin/pscyber-collector-lockdown.new /usr/local/sbin/pscyber-collector-lockdown \
  && ok "login lockdown helper installed (off until the platform turns it on)" \
  || warn "could not install the login lockdown helper"

# The self-update helper: what the Update button runs. Root-owned, takes no
# arguments, and fetches update.sh itself - pinned - so nothing can be passed in.
cat > /usr/local/sbin/pscyber-collector-update <<'EOF'
#!/usr/bin/env bash
# PSCyber collector self-update: fetch update.sh from the enrolled platform (pinned) and run it.
set -uo pipefail
ETC=/etc/pscyber-collector
PLATFORM=$(cat "$ETC/platform_url"); PLATFORM="${PLATFORM%/}"
CURL=(curl -sf --max-time 60 -k)
if [ -s "$ETC/platform.pem" ]; then
  PIN=$(openssl x509 -in "$ETC/platform.pem" -pubkey -noout 2>/dev/null | openssl pkey -pubin -outform der 2>/dev/null | openssl dgst -sha256 -binary | base64)
  [ -n "$PIN" ] && CURL+=(--pinnedpubkey "sha256//$PIN")
fi
T=$(mktemp); trap 'rm -f "$T"' EXIT
# pinned first; else the platform's public certificate, verified by the system CAs AND the hostname
"${CURL[@]}" "$PLATFORM/collector/update.sh" -o "$T" || curl -sf --max-time 60 "$PLATFORM/collector/update.sh" -o "$T" \
  || { echo "cannot fetch update.sh from $PLATFORM" >&2; exit 1; }
bash "$T"
EOF
chmod 755 /usr/local/sbin/pscyber-collector-update

# ------------------------------------------------------------------ services
cat > /etc/systemd/system/pscyber-heartbeat.service <<'EOF'
[Unit]
Description=PSCyber collector heartbeat to the SOC platform
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 /opt/pscyber-collector/heartbeat.py
EOF
cat > /etc/systemd/system/pscyber-heartbeat.timer <<'EOF'
[Unit]
Description=PSCyber collector heartbeat every minute
[Timer]
OnBootSec=30
OnUnitActiveSec=60
[Install]
WantedBy=timers.target
EOF
cat > /etc/systemd/system/pscyber-responder.service <<'EOF'
[Unit]
Description=PSCyber collector responder (site worker)
After=network-online.target
[Service]
Type=simple
ExecStart=/usr/bin/python3 /opt/pscyber-collector/responder.py
Restart=always
RestartSec=10
[Install]
WantedBy=multi-user.target
EOF

# The log guard (1.13.0+): keeps the disk from filling with our own already-sent files, and sends again what
# the agent dropped while it was stopped, cut off or over its rate. Restarted on every update to load its code;
# what it was waiting to send is in /var/lib/pscyber-collector and survives the restart.
cat > /etc/systemd/system/pscyber-logguard.service <<'EOF'
[Unit]
Description=PSCyber collector log guard (disk room, and logs the agent dropped sent again)
After=wazuh-agent.service rsyslog.service
[Service]
Type=simple
ExecStart=/usr/bin/python3 /opt/pscyber-collector/logguard.py
Restart=always
RestartSec=10
Nice=5
[Install]
WantedBy=multi-user.target
EOF

cat > /usr/local/bin/pscyber-collector <<'EOF'
#!/usr/bin/env bash
# PSCyber collector: status | update | site-agent-command | uninstall
case "${1:-status}" in
  status)
    echo "version                  $(cat /opt/pscyber-collector/VERSION 2>/dev/null)"
    for s in pscyber-tunnel wazuh-agent rsyslog pscyber-heartbeat.timer pscyber-responder pscyber-logguard; do
      printf '%-24s %s\n' "$s" "$(systemctl is-active "$s")"; done
    python3 - <<'PY' 2>/dev/null
import json
r = json.load(open("/etc/pscyber-collector/logguard.json")); d = r.get("disk") or {}; t = r.get("totals") or {}
if d.get("total_bytes"): print(f"disk free                {d['free_bytes'] / 2**30:.1f} of {d['total_bytes'] / 2**30:.1f} GB (our logs {d.get('ours_bytes', 0) / 2**30:.1f} GB)")
if r.get("gap"): print("log gap                  OPEN - the agent " + ("is dropping events" if r["gap"]["dropping"] else "may start dropping") + "; the lines will be sent again")
p = r.get("pending") or {}
if p.get("files"): print(f"waiting to send again    {p['bytes'] / 2**20:.1f} MB in {p['files']} file(s)")
print(f"sent again so far        {t.get('replayed_lines', 0)} lines in {t.get('gaps', 0)} gap(s)" + (f"; {t.get('lost_bytes')} bytes could not be ({t.get('lost_why')})" if t.get("lost_bytes") else ""))
PY
    grep -h "^status=" /var/ossec/var/run/wazuh-agentd.state 2>/dev/null | sed 's/^/wazuh agent /'
    echo "syslog sources: $(ls /var/log/pscyber/syslog 2>/dev/null | wc -l)"
    if ss -ltn 2>/dev/null | grep -q ':1520 '; then echo "device health relay      listening on 1520/tcp"; else echo "device health relay      not listening"; fi
    if ss -lunp 2>/dev/null | grep ':162 ' | grep -q python; then echo "SNMP trap receiver       listening on 162/udp"; else echo "SNMP trap receiver       NOT listening on 162/udp"; fi
    for b in /var/log/pscyber/syslog/*.backlog; do [ -f "$b" ] && echo "old log set aside        $b ($(du -h "$b" | cut -f1)) - already sent to the SOC, safe to delete"; done
    ;;
  update)
    [ "$(id -u)" -eq 0 ] || { echo "run as root: sudo pscyber-collector update"; exit 1; }
    /usr/local/sbin/pscyber-collector-update
    ;;
  site-agent-command)
    ip=$(hostname -I | awk '{print $1}')
    pw=$(python3 -c "import json;print(json.load(open('/etc/pscyber-collector/config.json')).get('site_agent_enroll_password',''))")
    grp=$(python3 -c "import json;print(json.load(open('/etc/pscyber-collector/config.json'))['group'])")
    raw="https://raw.githubusercontent.com/prosethsolutionsAI/pscyber-site-onboarding/main/agents"
    echo "One line per machine - installs the Wazuh agent AND live device health, both through this collector."
    echo "Each asks for the enrolment password (shown below - type or paste it when asked)."
    echo
    echo "Linux (as root):"
    echo "  curl -fsSL $raw/install-agent-linux.sh | sudo bash -s -- --collector $ip --group $grp"
    echo
    echo "Windows (PowerShell as Administrator):"
    echo "  iwr -UseBasicParsing $raw/install-agent-windows.ps1 -OutFile \$env:TEMP\\pscyber-agent.ps1; powershell -ExecutionPolicy Bypass -File \$env:TEMP\\pscyber-agent.ps1 -Collector $ip -Group $grp"
    echo
    if [ -n "$pw" ]; then echo "Enrolment password: $pw"
    else echo "(no enrolment password was provided by the platform - agents will be refused until ENROLL_PASSWORD is set there)"; fi
    echo "Add --no-health / -NoHealth to install the agent only."
    ;;
  uninstall)
    systemctl disable --now pscyber-tunnel pscyber-heartbeat.timer pscyber-responder pscyber-logguard 2>/dev/null
    systemctl stop wazuh-agent 2>/dev/null
    rm -f /etc/systemd/system/pscyber-tunnel.service /etc/systemd/system/pscyber-heartbeat.{service,timer} /etc/systemd/system/pscyber-responder.service /etc/systemd/system/pscyber-logguard.service
    rm -rf /var/lib/pscyber-collector
    rm -rf /etc/systemd/system/snmptrapd.service.d/pscyber.conf /etc/rsyslog.d/30-pscyber-collector.conf
    systemctl unmask snmptrapd.socket snmptrapd.service >/dev/null 2>&1   # 1.3.1+ masked it to take UDP 162
    systemctl daemon-reload; systemctl restart rsyslog 2>/dev/null; systemctl restart snmptrapd 2>/dev/null
    if command -v apt-get >/dev/null; then apt-get purge -y -qq wazuh-agent >/dev/null; else (dnf -y remove wazuh-agent || yum -y remove wazuh-agent) >/dev/null; fi
    rm -rf /var/ossec /etc/pscyber-collector /opt/pscyber-collector /var/log/pscyber /usr/local/bin/pscyber-collector /usr/local/sbin/pscyber-collector-update
    if command -v ufw >/dev/null; then
      for r in 514/udp 514/tcp 162/udp 1514/tcp 1515/tcp 1520/tcp; do ufw delete allow "$r" >/dev/null 2>&1; done
    fi
    if command -v firewall-cmd >/dev/null && firewall-cmd --state >/dev/null 2>&1; then
      for r in 514/udp 514/tcp 162/udp 1514/tcp 1515/tcp 1520/tcp; do firewall-cmd -q --permanent --remove-port="$r" >/dev/null 2>&1; done
      firewall-cmd -q --reload >/dev/null 2>&1
    fi
    echo "PSCyber collector removed. Ask the SOC to revoke it in the platform (Collectors page)."
    ;;
  *) echo "usage: pscyber-collector [status|update|site-agent-command|uninstall]"; exit 2 ;;
esac
EOF
chmod 755 /usr/local/bin/pscyber-collector

# 1.2.5: site machines send their live health (CPU, memory, disk) to this box on TCP 1520.
if command -v ufw >/dev/null && ufw status | grep -q "Status: active"; then
  ufw allow 1520/tcp comment "PSCyber collector device health" >/dev/null 2>&1 || true
fi
# RHEL / Rocky / Alma use firewalld, not ufw: without this a RHEL collector takes nothing in from the
# site - syslog 514, traps 162, the site agents' 1514/1515 and device health 1520 are all dropped.
if command -v firewall-cmd >/dev/null && firewall-cmd --state >/dev/null 2>&1; then
  for r in 514/udp 514/tcp 162/udp 1514/tcp 1515/tcp 1520/tcp; do
    firewall-cmd -q --permanent --add-port="$r" >/dev/null 2>&1 || true
  done
  firewall-cmd -q --reload >/dev/null 2>&1 \
    && ok "firewalld: opened 514/udp+tcp, 162/udp, 1514-1515/tcp, 1520/tcp for the site's devices and agents" \
    || warn "firewalld did not reload - open 514/udp, 514/tcp, 162/udp, 1514/tcp, 1515/tcp, 1520/tcp by hand"
fi

systemctl daemon-reload
systemctl enable --now pscyber-heartbeat.timer >/dev/null 2>&1 || warn "heartbeat timer did not start (journalctl -u pscyber-heartbeat)"
systemctl enable pscyber-responder >/dev/null 2>&1
systemctl restart pscyber-responder || warn "responder did not start (journalctl -u pscyber-responder)"
systemctl enable pscyber-logguard >/dev/null 2>&1
systemctl restart pscyber-logguard || warn "log guard did not start (journalctl -u pscyber-logguard)"

# The Wazuh agent IS the collector's log path (1.10.0+). An update never used to look at it, so an agent
# left disabled - a Red Hat box whose agent was never enabled, then rebooted - stayed down however many
# times Update was pressed, and the card kept saying "down: wazuh-agent". Enable it, start it if it is
# not running (a running agent is left alone), and say why when it will not stay up.
#
# WHY the enable can fail: the wazuh-agent package ALSO ships a SysV init script, so on Red Hat
# `systemctl enable` hands off to systemd-sysv-install, which the chkconfig package provides. A minimal
# RHEL 9 has no chkconfig, the enable fails ("systemd-sysv-install: No such file or directory") - which
# is how that box's agent came to be disabled in the first place. So: install chkconfig if it is the
# missing piece, else make the one link `systemctl enable` would have made. And start the agent as its
# OWN step - `enable --now` skips the start when the enable fails.
agent_wanted() { [ -e /etc/systemd/system/multi-user.target.wants/wazuh-agent.service ]; }
enable_agent() {
  systemctl enable wazuh-agent >/dev/null 2>&1 && return 0
  if [ ! -x /usr/lib/systemd/systemd-sysv-install ] && { command -v dnf || command -v yum; } >/dev/null; then
    pkg_install 120 chkconfig && systemctl enable wazuh-agent >/dev/null 2>&1 && return 0
  fi
  local unit; unit=$(systemctl show -p FragmentPath --value wazuh-agent 2>/dev/null)
  [ -n "$unit" ] && [ -f "$unit" ] || return 1
  mkdir -p /etc/systemd/system/multi-user.target.wants \
    && ln -sf "$unit" /etc/systemd/system/multi-user.target.wants/wazuh-agent.service \
    && systemctl daemon-reload
}
if systemctl list-unit-files wazuh-agent.service --no-legend 2>/dev/null | grep -q wazuh-agent; then
  if ! agent_wanted && ! systemctl is-enabled --quiet wazuh-agent 2>/dev/null; then
    if enable_agent; then ok "Wazuh agent now starts at boot"; else warn "could not set the Wazuh agent to start at boot"; fi
  fi
  if ! systemctl is-active --quiet wazuh-agent; then
    say "starting the Wazuh agent (it was not running)"
    systemctl start wazuh-agent >/dev/null 2>&1; sleep 5
    if systemctl is-active --quiet wazuh-agent; then
      ok "Wazuh agent running"
    else
      warn "the Wazuh agent will not start - its log says:"
      tail -n 15 /var/ossec/logs/ossec.log 2>/dev/null | sed 's/^/     /'
      journalctl -u wazuh-agent -n 10 --no-pager 2>/dev/null | sed 's/^/     /'
    fi
  fi
else
  warn "no Wazuh agent installed on this collector - logs cannot reach the SOC; re-run the installer"
fi

# Report the new version straight away, so the platform stops showing the update as pending.
python3 "$OPT/heartbeat.py" >/dev/null 2>&1 || warn "heartbeat failed - the platform will show the new version at the next successful one"
ok "PSCyber Site Collector is now $NEW"

# ------------------------------------------------------------------ Ansible (1.2.0+), LAST
# This box is the site's Ansible control node for APPROVED playbooks from the SOC's Script
# writer: ansible-core from the distribution, plus sshpass (password SSH). Last and optional
# on purpose: the collector above is already updated and reporting, so a slow or failed
# install costs only playbook runs (the platform refuses them, saying why) - never the update.
# Terraform is deliberately NOT installed here: its state would live on this box.
if ! command -v ansible-playbook >/dev/null || ! command -v sshpass >/dev/null; then
  say "installing Ansible (ansible-core, sshpass) - can take a few minutes, at most 10 each step"
  if command -v apt-get >/dev/null; then
    pkg_install 600 ansible-core sshpass
  else
    pkg_install 600 ansible-core
    pkg_install 300 sshpass || { pkg_install 300 epel-release && pkg_install 300 sshpass; }
  fi
  python3 "$OPT/heartbeat.py" >/dev/null 2>&1  # tell the platform playbooks can run now
fi
if command -v ansible-playbook >/dev/null && command -v sshpass >/dev/null; then
  ok "Ansible $(ansible-playbook --version 2>/dev/null | head -n1 | sed 's/.*core //; s/]//')"
else
  warn "Ansible or sshpass could not be installed (no package mirror reachable?) - approved playbooks cannot run from this collector; scripts still can. Re-run: sudo pscyber-collector update"
fi
