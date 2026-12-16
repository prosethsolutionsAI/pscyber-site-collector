#!/usr/bin/env bash
# PSCyber Site Collector - Microsoft 365 audit logs.
#
# Microsoft 365 cannot SEND logs anywhere. The Wazuh agent on this collector
# PULLS them, every minute, from Microsoft's Office 365 Management Activity API
# (outbound HTTPS 443 only), and they travel to the SOC through the collector's
# tunnel like everything else - labelled as this customer.
#
#   sudo PSCYBER_O365_TENANT=<tenant id> PSCYBER_O365_CLIENT=<client id> bash o365.sh
#   sudo PSCYBER_O365_REMOVE=1 bash o365.sh        # stop collecting, remove the secret
#
# Optional: PSCYBER_O365_SUBS (comma list, default: all five; '' = none, with DEFENDER=1)
#           PSCYBER_O365_API_TYPE (commercial | gcc | gcc-high, default commercial)
#           PSCYBER_O365_DEFENDER=1 - ALSO pull Microsoft Defender XDR alerts and incidents
#             through Microsoft Graph (Wazuh's ms-graph module, Wazuh 4.6+). The same app needs
#             Microsoft Graph -> Application -> SecurityAlert.Read.All + SecurityIncident.Read.All.
#
# The client secret is ASKED for (typing hidden) and kept only on this machine:
# never on a command line, never in the platform. For the audit logs it is in a
# file only Wazuh can read. Wazuh's Graph module has no secret-file option, so for
# Defender it sits inside ossec.conf - which is root:wazuh, mode 640, like that file.
# Everything is tested against Microsoft BEFORE the agent is touched, and the
# previous agent configuration is put back if the agent does not come up.
set -uo pipefail

TENANT="${PSCYBER_O365_TENANT:-}"
CLIENT="${PSCYBER_O365_CLIENT:-}"
SUBS="${PSCYBER_O365_SUBS-Audit.AzureActiveDirectory,Audit.Exchange,Audit.SharePoint,Audit.General,DLP.All}"
API_TYPE="${PSCYBER_O365_API_TYPE:-commercial}"
DEFENDER="${PSCYBER_O365_DEFENDER:-0}"
REMOVE="${PSCYBER_O365_REMOVE:-0}"

OSSEC=/var/ossec
CONF="$OSSEC/etc/ossec.conf"
SECRET_FILE="$OSSEC/etc/pscyber-o365.secret"
BACKUP="$CONF.pscyber-o365.bak"
MARK_BEGIN="PSCYBER-O365 BEGIN"
MARK_END="PSCYBER-O365 END"
GRAPH_BEGIN="PSCYBER-MSGRAPH BEGIN"
GRAPH_END="PSCYBER-MSGRAPH END"

say()  { printf '\n\033[1m==> %s\033[0m\n' "$*"; }
ok()   { printf '    \033[32mok\033[0m %s\n' "$*"; }
warn() { printf '    \033[33m!!\033[0m %s\n' "$*"; }
die()  { printf '\n\033[31mERROR:\033[0m %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || die "run as root: sudo ... bash o365.sh"
[ -f "$CONF" ] || die "no Wazuh agent here ($CONF missing) - run this on the customer's site collector"
command -v python3 >/dev/null || die "python3 is needed (the collector installer puts it there)"
[ -d /etc/pscyber-collector ] || warn "this does not look like a PSCyber site collector - the logs will be labelled with whichever customer this agent belongs to"
WAZUH_GROUP=wazuh; getent group wazuh >/dev/null || WAZUH_GROUP=ossec

strip_block() {  # remove our blocks (audit logs AND Defender) from ossec.conf - safe when they are not there
  python3 - "$CONF" "$MARK_BEGIN" "$MARK_END" "$GRAPH_BEGIN" "$GRAPH_END" <<'PY'
import sys
path, marks = sys.argv[1], [tuple(sys.argv[2:4]), tuple(sys.argv[4:6])]
lines, out, skip = open(path).read().split("\n"), [], None
for line in lines:
    if skip is None:
        hit = next((m for m in marks if m[0] in line), None)
        if hit:
            skip = hit[1]
            continue
        out.append(line)
    elif skip in line:
        skip = None
# The blocks were appended after a blank line: drop the trailing blank lines they
# leave, so a remove gives back the file exactly as it was (tested byte for byte).
open(path, "w").write("\n".join(out).rstrip("\n") + "\n")
PY
}

restart_or_restore() {
  systemctl restart wazuh-agent
  sleep 5
  if ! systemctl is-active --quiet wazuh-agent; then
    warn "the Wazuh agent did not start with the new configuration - putting the previous one back"
    cp -p "$BACKUP" "$CONF"
    systemctl restart wazuh-agent
    rm -f "$BACKUP"
    die "configuration refused by the agent; nothing changed. Last agent log lines:
$(tail -n 15 "$OSSEC/logs/ossec.log" 2>/dev/null)"
  fi
  # the backup may hold the Defender secret (ossec.conf carries it): not left lying around once it is not needed
  rm -f "$BACKUP"
}

# ------------------------------------------------------------------ remove
if [ "$REMOVE" = 1 ]; then
  say "stopping Microsoft 365 log collection (audit logs and Defender alerts)"
  cp -p "$CONF" "$BACKUP"
  strip_block
  rm -f "$SECRET_FILE"
  restart_or_restore
  ok "removed - the agent no longer pulls Microsoft 365 logs or Defender alerts, and the secret is deleted"
  echo "    (also delete the client secret in Entra ID -> App registrations, if nothing else uses it)"
  exit 0
fi

# ------------------------------------------------------------------ inputs
GUID='^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'
[[ "$TENANT" =~ $GUID ]] || die "PSCYBER_O365_TENANT must be the customer's Directory (tenant) ID - a GUID like 1b2c3d4e-..."
[[ "$CLIENT" =~ $GUID ]] || die "PSCYBER_O365_CLIENT must be the app's Application (client) ID - a GUID"
case "$API_TYPE" in
  commercial) LOGIN=login.microsoftonline.com; MANAGE=manage.office.com;     GRAPH=graph.microsoft.com; GRAPH_TYPE=global ;;
  gcc)        LOGIN=login.microsoftonline.com; MANAGE=manage-gcc.office.com; GRAPH=graph.microsoft.com; GRAPH_TYPE=global ;;
  gcc-high)   LOGIN=login.microsoftonline.us;  MANAGE=manage.office365.us;   GRAPH=graph.microsoft.us;  GRAPH_TYPE=gcc-high ;;
  *) die "PSCYBER_O365_API_TYPE must be commercial, gcc or gcc-high" ;;
esac
case "$DEFENDER" in 0|1) ;; *) die "PSCYBER_O365_DEFENDER must be 1 (pull Defender alerts) or 0" ;; esac
if [ "$DEFENDER" = 1 ]; then
  # Wazuh's Microsoft Graph module arrived in 4.6.0
  AGENT_VER=$("$OSSEC/bin/wazuh-control" info -v 2>/dev/null | tr -d 'v ' )
  python3 - "$AGENT_VER" <<'PY' || die "Microsoft Defender alerts need Wazuh agent 4.6 or newer on this collector (found '${AGENT_VER:-unknown}') - upgrade the agent first"
import sys
try:
    sys.exit(0 if tuple(int(x) for x in sys.argv[1].split(".")[:2]) >= (4, 6) else 1)
except ValueError:
    sys.exit(1)
PY
fi
SUB_XML=""
IFS=',' read -r -a SUB_LIST <<< "$SUBS"
for s in "${SUB_LIST[@]}"; do
  s="${s// /}"
  case "$s" in
    Audit.AzureActiveDirectory|Audit.Exchange|Audit.SharePoint|Audit.General|DLP.All)
      SUB_XML+="      <subscription>$s</subscription>"$'\n' ;;
    "") ;;
    *) die "unknown log type '$s' - use Audit.AzureActiveDirectory, Audit.Exchange, Audit.SharePoint, Audit.General, DLP.All" ;;
  esac
done
[ -n "$SUB_XML" ] || [ "$DEFENDER" = 1 ] || die "choose at least one log type (PSCYBER_O365_SUBS), or PSCYBER_O365_DEFENDER=1"

echo
echo "  Customer tenant : $TENANT"
echo "  App (client) ID : $CLIENT"
echo "  Log types       : ${SUBS:-none (Defender only)}"
echo "  Defender alerts : $([ "$DEFENDER" = 1 ] && echo "yes - alerts and incidents through Microsoft Graph" || echo no)"
read -r -s -p "  Client secret (the VALUE, not the secret ID - typing is hidden): " SECRET </dev/tty
echo
[ -n "$SECRET" ] || die "no client secret given"

WORK=$(mktemp -d) || die "mktemp failed"
chmod 700 "$WORK"
trap 'rm -rf "$WORK"' EXIT

# ------------------------------------------------------------------ test against Microsoft first
HOSTS="$LOGIN"
[ -n "$SUB_XML" ] && HOSTS="$HOSTS $MANAGE"
[ "$DEFENDER" = 1 ] && HOSTS="$HOSTS $GRAPH"
say "checking this collector can reach Microsoft (outbound HTTPS 443)"
for h in $HOSTS; do
  curl -s -o /dev/null --max-time 15 "https://$h/" && ok "$h reachable" \
    || die "cannot reach https://$h - allow the collector OUTBOUND TCP 443 to: $HOSTS"
done

sign_in() {  # $1 = the API the token is for, $2 = where the Authorization header goes (0600)
  printf '%s' "$SECRET" | curl -s --max-time 30 -o "$WORK/token.json" -X POST "https://$LOGIN/$TENANT/oauth2/v2.0/token" \
    --data-urlencode "client_id=$CLIENT" --data-urlencode "grant_type=client_credentials" \
    --data-urlencode "scope=https://$1/.default" --data-urlencode "client_secret@-" \
    || die "the sign-in request failed - check the outbound firewall"
  python3 - "$WORK/token.json" "$2" <<'PY' || exit 1
import json, os, sys
try:
    d = json.load(open(sys.argv[1]))
except Exception:
    sys.exit("\n\033[31mERROR:\033[0m Microsoft returned something unexpected - try again")
if "access_token" not in d:
    msg = (d.get("error_description") or d.get("error") or "unknown").split("\r\n")[0].split(" Trace ID")[0]
    hint = ""
    if "AADSTS7000215" in msg: hint = " -> the secret is wrong: paste the secret VALUE (shown once when it was created), not its ID"
    elif "AADSTS700016" in msg: hint = " -> no app with this client ID in this tenant: check both IDs"
    elif "AADSTS90002" in msg: hint = " -> no such tenant: check the Directory (tenant) ID"
    elif "AADSTS7000222" in msg: hint = " -> the secret has EXPIRED: create a new one in Entra ID"
    sys.exit(f"\n\033[31mERROR:\033[0m Microsoft refused the sign-in: {msg}{hint}")
fd = os.open(sys.argv[2], os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
os.write(fd, f"Authorization: Bearer {d['access_token']}\n".encode())
os.close(fd)
PY
  rm -f "$WORK/token.json"
}

if [ -n "$SUB_XML" ]; then
  say "signing in to the Office 365 Management API (tests the IDs and the secret)"
  sign_in "$MANAGE" "$WORK/auth.hdr"
  ok "signed in"
  say "checking the app may read the audit logs (ActivityFeed.Read + admin consent)"
  CODE=$(curl -s --max-time 30 -o "$WORK/subs.json" -w '%{http_code}' -H @"$WORK/auth.hdr" \
    "https://$MANAGE/api/v1.0/$TENANT/activity/feed/subscriptions/list")
  case "$CODE" in
    200) ok "permission granted" ;;
    401|403) die "Microsoft says the app may not read audit logs (HTTP $CODE). In Entra ID -> App registrations -> this app -> API permissions:
       add 'Office 365 Management APIs' -> Application -> ActivityFeed.Read (and ActivityFeed.ReadDlp for DLP),
       then press 'Grant admin consent'. Wait a few minutes and run this again." ;;
    *) die "unexpected answer from Microsoft (HTTP $CODE): $(head -c 400 "$WORK/subs.json")
       If it mentions auditing: turn on audit logging in Microsoft Purview -> Audit, then run this again." ;;
  esac
fi

if [ "$DEFENDER" = 1 ]; then
  say "signing in to Microsoft Graph (for Defender alerts)"
  sign_in "$GRAPH" "$WORK/graph.hdr"
  ok "signed in"
  for rel in alerts_v2 incidents; do
    perm=SecurityAlert.Read.All; [ "$rel" = incidents ] && perm=SecurityIncident.Read.All
    say "checking the app may read Defender $rel ($perm + admin consent)"
    CODE=$(curl -s --max-time 30 -o "$WORK/graph.json" -w '%{http_code}' -H @"$WORK/graph.hdr" \
      "https://$GRAPH/v1.0/security/$rel?\$top=1")
    case "$CODE" in
      200) ok "permission granted" ;;
      401|403) die "Microsoft says the app may not read Defender $rel (HTTP $CODE). In Entra ID -> App registrations -> this app -> API permissions:
       add 'Microsoft Graph' -> Application -> $perm, then press 'Grant admin consent'.
       Wait a few minutes and run this again. (Nothing on this collector was changed.)" ;;
      *) die "unexpected answer from Microsoft Graph (HTTP $CODE): $(head -c 400 "$WORK/graph.json")" ;;
    esac
  done
fi

# ------------------------------------------------------------------ configure the agent
say "configuring the Wazuh agent"
cp -p "$CONF" "$BACKUP" || die "cannot back up $CONF"
strip_block
if [ -n "$SUB_XML" ]; then
  ( umask 027; printf '%s' "$SECRET" > "$SECRET_FILE" ) || die "cannot write $SECRET_FILE"
  chown "root:$WAZUH_GROUP" "$SECRET_FILE" && chmod 640 "$SECRET_FILE"
  ok "secret stored in $SECRET_FILE (root and Wazuh only)"
  cat >> "$CONF" <<EOF

<!-- $MARK_BEGIN - written by the PSCyber o365.sh; run it again to change, PSCYBER_O365_REMOVE=1 to remove -->
<ossec_config>
  <office365>
    <enabled>yes</enabled>
    <interval>1m</interval>
    <curl_max_size>1M</curl_max_size>
    <only_future_events>yes</only_future_events>
    <api_auth>
      <tenant_id>$TENANT</tenant_id>
      <client_id>$CLIENT</client_id>
      <client_secret_path>$SECRET_FILE</client_secret_path>
      <api_type>$API_TYPE</api_type>
    </api_auth>
    <subscriptions>
$SUB_XML    </subscriptions>
  </office365>
</ossec_config>
<!-- $MARK_END -->
EOF
else
  rm -f "$SECRET_FILE"   # no audit logs any more: their secret file goes too
fi
if [ "$DEFENDER" = 1 ]; then
  # Wazuh's Graph module reads the secret only from its own <secret_value>: written XML-escaped, by python
  # from stdin (never a command line), into ossec.conf - root:wazuh 640, the same as the secret file.
  # (the program goes in a file first: "python3 -" would read its stdin for the program, not the secret)
  cat > "$WORK/msgraph.py" <<'PY'
import sys
from xml.sax.saxutils import escape
conf, begin, end, tenant, client, api_type = sys.argv[1:7]
secret = escape(sys.stdin.read())
block = f"""
<!-- {begin} - Microsoft Defender alerts, written by the PSCyber o365.sh; run it again to change, PSCYBER_O365_REMOVE=1 to remove -->
<ossec_config>
  <ms-graph>
    <enabled>yes</enabled>
    <only_future_events>yes</only_future_events>
    <curl_max_size>10M</curl_max_size>
    <run_on_start>yes</run_on_start>
    <interval>5m</interval>
    <version>v1.0</version>
    <api_auth>
      <client_id>{client}</client_id>
      <tenant_id>{tenant}</tenant_id>
      <secret_value>{secret}</secret_value>
      <api_type>{api_type}</api_type>
    </api_auth>
    <resource>
      <name>security</name>
      <relationship>alerts_v2</relationship>
      <relationship>incidents</relationship>
    </resource>
  </ms-graph>
</ossec_config>
<!-- {end} -->
"""
with open(conf, "a") as f:
    f.write(block)
PY
  printf '%s' "$SECRET" | python3 "$WORK/msgraph.py" "$CONF" "$GRAPH_BEGIN" "$GRAPH_END" "$TENANT" "$CLIENT" "$GRAPH_TYPE" \
    || { cp -p "$BACKUP" "$CONF"; rm -f "$BACKUP"; die "cannot write the Defender settings - $CONF put back as it was"; }
  ok "Defender settings added (the secret is inside $CONF, readable by root and Wazuh only)"
fi
unset SECRET
restart_or_restore
ok "Wazuh agent restarted"

sleep 10
ERRS=$(tail -n 300 "$OSSEC/logs/ossec.log" 2>/dev/null | grep -iE 'office365|ms-graph|ms_graph' | grep -iE 'error|warn' | tail -n 5)
if [ -n "$ERRS" ]; then
  warn "the agent reported problems:"
  echo "$ERRS" | sed 's/^/      /'
else
  ok "no Microsoft errors in the agent log"
fi

say "done"
[ -n "$SUB_XML" ] && echo "    Audit logs: the first events arrive within about 15 minutes (Microsoft publishes them with a delay)."
[ "$DEFENDER" = 1 ] && echo "    Defender: checked every 5 minutes - a new Defender alert or incident appears within about 5 minutes."
echo "    They show up in the platform: Customers -> this customer -> Onboarding -> Microsoft 365 logs."
echo "    Only NEW activity is collected from now on - nothing older is pulled."
