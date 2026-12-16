#!/usr/bin/env python3
"""PSCyber collector heartbeat: tell the SOC platform this collector is alive and
healthy. Runs every minute (systemd timer). Standard library only.

Sends nothing from the logs themselves - only service states, the Wazuh agent's
connection state, how many devices are sending syslog, file sizes, and (1.2.2+) the
box's own CPU, load, memory and disk use.
"""
from __future__ import annotations   # Python 3.9 (RHEL 9) - see responder.py

import json
import os
import platform
import ssl
import subprocess
import time
import urllib.error
import urllib.request

ETC = "/etc/pscyber-collector"


def active(unit: str) -> str:
    try:
        return subprocess.run(["systemctl", "is-active", unit], capture_output=True, text=True, timeout=5).stdout.strip()
    except Exception:  # noqa: BLE001
        return "unknown"


def _importable(module: str) -> bool:
    import importlib.util
    return importlib.util.find_spec(module) is not None


def ansible_version() -> str:
    """'2.19.4' when ansible-playbook and sshpass are both here, else '' (cannot run playbooks)."""
    import shutil
    if not (shutil.which("ansible-playbook") and shutil.which("sshpass")):
        return ""
    try:
        first = subprocess.run(["ansible-playbook", "--version"], capture_output=True, text=True, timeout=20).stdout.splitlines()[0]
        return first.split("[core")[-1].strip(" ]") if "[core" in first else first.split()[-1]
    except Exception:  # noqa: BLE001
        return ""


def agent_state() -> dict:
    out = {}
    try:
        for line in open("/var/ossec/var/run/wazuh-agentd.state"):
            if "=" in line and not line.startswith("#"):
                k, v = line.strip().split("=", 1)
                out[k] = v.strip("'")
    except OSError:
        pass
    return {k: out.get(k) for k in ("status", "last_keepalive", "last_ack", "msg_count", "msg_sent")}


REAL_FS = {"ext2", "ext3", "ext4", "xfs", "btrfs", "zfs", "vfat", "ntfs", "f2fs", "jfs", "reiserfs"}


def system(proc: str = "/proc", mounts: str = "/proc/mounts") -> dict:
    """The box's own CPU, load, memory and disk use - numbers only. The platform shows them on
    the Site collectors page and warns before a disk fills (1.2.2+)."""
    out: dict = {}
    try:
        def stat():
            v = [int(x) for x in open(f"{proc}/stat").readline().split()[1:9]]
            return sum(v), v[3] + v[4]
        t1, i1 = stat()
        time.sleep(1)
        t2, i2 = stat()
        if t2 > t1:
            out["cpu_pct"] = round(100.0 * ((t2 - t1) - (i2 - i1)) / (t2 - t1), 1)
        out["load"] = [float(x) for x in open(f"{proc}/loadavg").read().split()[:3]]
        out["cores"] = os.cpu_count()
        mem = {line.split(":")[0]: int(line.split()[1]) for line in open(f"{proc}/meminfo") if len(line.split()) > 1}
        out["mem_total_kb"], out["mem_avail_kb"] = mem.get("MemTotal"), mem.get("MemAvailable")
        out["uptime_s"] = int(float(open(f"{proc}/uptime").read().split()[0]))
    except (OSError, ValueError, IndexError):
        pass
    disks, seen = [], set()
    try:
        for line in open(mounts):
            dev, mnt, fstype = line.split()[:3]
            if fstype not in REAL_FS or dev in seen:
                continue
            seen.add(dev)  # one line per device: bind mounts repeat it
            mnt = mnt.replace("\\040", " ")
            try:
                st = os.statvfs(mnt)
            except (OSError, AttributeError):
                continue
            size = st.f_blocks * st.f_frsize // 1024
            used = (st.f_blocks - st.f_bfree) * st.f_frsize // 1024
            if size:
                disks.append({"mount": mnt, "size_kb": size, "used_kb": used,
                              "pct": round(100.0 * used / (used + st.f_bavail * st.f_frsize // 1024 or 1), 1)})
    except OSError:
        pass
    out["disks"] = disks[:15]
    return out


def feeds() -> dict:
    """1.2.3+: is the cloud-feed file read by the Wazuh agent, and how big is each feed file."""
    try:
        localfile = "PSCYBER-FEEDS" in open("/var/ossec/etc/ossec.conf").read()
    except OSError:
        localfile = False
    files = {}
    try:
        for f in os.listdir("/var/log/pscyber/feeds"):
            if f.endswith(".json"):
                files[f[:-5]] = os.path.getsize(f"/var/log/pscyber/feeds/{f}")
    except OSError:
        pass
    return {"localfile": localfile, "files": files}


def site_ip() -> str:
    """1.2.7+: this box's address ON THE SITE NETWORK - what agents and devices there must use. The
    platform cannot see it: a site collector reaches us through the customer's NAT, so the address
    we see is their public one. The same first address `site-agent-command` prints; a private one
    is preferred if the box has several."""
    import ipaddress
    try:
        addrs = subprocess.run(["hostname", "-I"], capture_output=True, text=True, timeout=5).stdout.split()
    except (OSError, subprocess.SubprocessError):
        return ""
    v4 = [a for a in addrs if ":" not in a]
    private = [a for a in v4 if ipaddress.ip_address(a).is_private and not a.startswith(("172.17.", "127."))]
    return (private or v4 or [""])[0]


def agent_peers() -> list:
    """1.3.3+: the site machines whose Wazuh agent is connected THROUGH this box right now (TCP 1514
    / 1515) - the collector's own agent and this box's addresses left out. Addresses only."""
    try:
        out = subprocess.run(["ss", "-Htn", "state", "established", "( sport = :1514 or sport = :1515 )"],
                             capture_output=True, text=True, timeout=5).stdout
        own = set(subprocess.run(["hostname", "-I"], capture_output=True, text=True, timeout=5).stdout.split())
    except (OSError, subprocess.SubprocessError):
        return []
    peers = set()
    for line in out.splitlines():
        cols = line.split()
        if len(cols) >= 4:
            ip = cols[3].rsplit(":", 1)[0].strip("[]").removeprefix("::ffff:")
            if ip and not ip.startswith("127.") and ip != "::1" and ip not in own:
                peers.add(ip)
    return sorted(peers)[:200]


def os_release() -> str:
    """The box's OS as its own /etc/os-release names it ("Ubuntu 24.04.3 LTS", "Red Hat Enterprise Linux 9.7
    (Plow)") - "" when it cannot be read. platform.platform() gives only the kernel and glibc."""
    try:
        with open("/etc/os-release") as f:
            return next((ln.split("=", 1)[1].strip().strip('"') for ln in f if ln.startswith("PRETTY_NAME=")), "")[:120]
    except OSError:
        return ""


def _openssl_version() -> str:
    """"OpenSSL 3.0.13 30 Jan 2024" -> "3.0.13" (the box's openssl command; "" when it is missing)."""
    try:
        out = subprocess.run(["openssl", "version"], capture_output=True, text=True, timeout=5,
                             stdin=subprocess.DEVNULL).stdout.split()
    except (OSError, subprocess.SubprocessError):
        return ""
    return out[1][:30] if len(out) > 1 and out[0] == "OpenSSL" else ""


def trap_receiver() -> str:
    """"active" when UDP 162 is being listened on (the responder's receiver, or snmptrapd on an older box)."""
    try:
        out = subprocess.run(["ss", "-lun"], capture_output=True, text=True, timeout=5).stdout
    except (OSError, subprocess.SubprocessError):
        return "unknown"
    return "active" if any(":162 " in line for line in out.splitlines()) else "inactive"


LOCKDOWN = "/usr/local/sbin/pscyber-collector-lockdown"


def lockdown(arg: str = "status") -> dict:
    """1.8.0+: login lockdown of THIS box (collector/lockdown.sh). Reports what the box IS -
    never what was asked: {"state","since","ssh","nologin","root"} (+ "error" on failure)."""
    if not os.path.exists(LOCKDOWN):
        return {"state": "unavailable", "error": "the lockdown helper is not installed - update the collector"}
    try:
        r = subprocess.run([LOCKDOWN, arg], capture_output=True, text=True, timeout=120)
    except (OSError, subprocess.SubprocessError) as e:
        return {"state": "unknown", "error": f"could not run the lockdown helper: {e}"}
    lines = (r.stdout + r.stderr).strip().splitlines()
    status = next((ln for ln in reversed(lines) if ln.startswith("state=")), "")
    out = dict(kv.split("=", 1) for kv in status.split() if "=" in kv)
    if r.returncode != 0 or not status:
        out["error"] = (next((ln for ln in lines if ln.startswith("error:")), "") or " ".join(lines) or f"exit {r.returncode}")[-500:]
        out.setdefault("state", "unknown")
    return out


OSSEC_CONF = "/var/ossec/etc/ossec.conf"
AGENTD_STATE = "/var/ossec/var/run/wazuh-agentd.state"
BUFFER_RESULT = f"{ETC}/agent-buffer.json"   # the last change asked for, and how it went
# Wazuh's own allowed ranges (ossec-conf client_buffer): queue 1..100000 events, 1..1000 events/second
QUEUE_MAX, EPS_MAX = 100000, 1000


def _buffer_conf(text: str) -> dict:
    """The agent's <client_buffer> as written in ossec.conf - Wazuh's defaults where a value is absent."""
    import re
    block = re.search(r"<client_buffer>(.*?)</client_buffer>", text, re.S)
    body = block.group(1) if block else ""

    def val(tag, default):
        m = re.search(rf"<{tag}>\s*([^<\s]+)\s*</{tag}>", body)
        return m.group(1) if m else default
    try:
        return {"disabled": val("disabled", "no") == "yes", "queue_size": int(val("queue_size", "5000")),
                "events_per_second": int(val("events_per_second", "500"))}
    except ValueError:
        return {"disabled": False, "queue_size": None, "events_per_second": None}


def agent_buffer() -> dict:
    """1.9.0+: the Wazuh agent's event buffer - its limit as configured, and how full it is NOW
    (wazuh-agentd.state msg_buffer, refreshed by the agent every 5 s). When it fills, events are
    DROPPED (Wazuh rule 203) - a busy site needs a higher limit, set on the Site collectors page."""
    try:
        out = _buffer_conf(open(OSSEC_CONF).read())
    except OSError:
        out = {}
    try:
        st = {k: v.strip().strip("'") for k, v in (ln.split("=", 1) for ln in open(AGENTD_STATE) if "=" in ln and not ln.startswith("#"))}
        if (st.get("msg_buffer") or "").isdigit():
            out["msg_buffer"] = int(st["msg_buffer"])
    except OSError:
        pass
    try:
        out["last_change"] = json.load(open(BUFFER_RESULT))
    except (OSError, ValueError):
        pass
    return out


def _set_buffer(text: str, queue: int, eps: int) -> str:
    """ossec.conf with the agent's FIRST <client_buffer> set to these values (on, not disabled) - or a
    new block of our own when it has none. Nothing else in the file changes."""
    import re
    block = (f"<client_buffer>\n    <disabled>no</disabled>\n    <queue_size>{queue}</queue_size>\n"
             f"    <events_per_second>{eps}</events_per_second>\n  </client_buffer>")
    if re.search(r"<client_buffer>.*?</client_buffer>", text, re.S):
        return re.sub(r"<client_buffer>.*?</client_buffer>", lambda _m: block, text, count=1, flags=re.S)
    return text.rstrip("\n") + f"\n\n<!-- PSCYBER-BUFFER - the log rate set on the platform's Site collectors page -->\n" \
                                f"<ossec_config>\n  {block}\n</ossec_config>\n"


def apply_buffer(want: dict) -> None:
    """The platform set this site's log rate. Written into ossec.conf, the agent restarted - and the
    old file put back if the agent does not come up. A change that FAILED is not tried again every
    minute: only when something different is asked for."""
    try:
        queue, eps = int(want.get("queue_size")), int(want.get("events_per_second"))
    except (TypeError, ValueError):
        return
    if not (1 <= queue <= QUEUE_MAX and 1 <= eps <= EPS_MAX):
        return
    try:
        last = json.load(open(BUFFER_RESULT))
        if last.get("queue_size") == queue and last.get("events_per_second") == eps and last.get("error"):
            return
    except (OSError, ValueError):
        pass
    result = {"queue_size": queue, "events_per_second": eps, "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    try:
        before = open(OSSEC_CONF).read()
        st = os.stat(OSSEC_CONF)
        tmp = OSSEC_CONF + ".pscyber-buffer.new"
        with open(tmp, "w") as f:
            f.write(_set_buffer(before, queue, eps))
        os.chown(tmp, st.st_uid, st.st_gid)
        os.chmod(tmp, st.st_mode & 0o7777)
        os.replace(tmp, OSSEC_CONF)
        subprocess.run(["systemctl", "restart", "wazuh-agent"], capture_output=True, timeout=120)
        time.sleep(5)
        if active("wazuh-agent") != "active":
            with open(OSSEC_CONF, "w") as f:
                f.write(before)
            subprocess.run(["systemctl", "restart", "wazuh-agent"], capture_output=True, timeout=120)
            result["error"] = "the Wazuh agent did not start with the new limit - the previous settings were put back"
    except (OSError, subprocess.SubprocessError) as e:
        result["error"] = f"could not change the agent's settings: {e}"[:300]
    with open(os.open(BUFFER_RESULT, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
        json.dump(result, f)


def log_guard() -> dict | None:
    """1.13.0+: the log guard's own report (logguard.py) - None when it is not running here. A report older
    than two minutes means the guard itself stopped, and says so."""
    try:
        rep = json.load(open(f"{ETC}/logguard.json"))
    except (OSError, ValueError):
        return None
    rep["running"] = active("pscyber-logguard") == "active" and time.time() - float(rep.get("at") or 0) < 120
    return rep


def apply_lockdown(want: dict) -> None:
    """The platform said what this box's logins must be. The contact line for the banner goes
    through a root-only file; the helper cuts it to printable text again."""
    state = str(want.get("state") or "")
    if state not in ("on", "off"):
        return
    if state == "on":
        text = "".join(ch for ch in str(want.get("contact") or "") if ch.isprintable())[:200]
        with open(os.open(f"{ETC}/lockdown-contact", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
            f.write(text)
    lockdown(state)


# ------------------------------------------------------------------ diagnostics (1.9.1+)
# The SOC pressed Diagnostics: answer with a FIXED, read-only set of checks. The platform sends only
# a request id, never a command - everything run here is written below. Read-only: nothing is
# restarted, changed or written except this answer. Every step is bounded; the whole run is too.
DIAG_BUDGET = 60
_SECRETISH = None


def _redact(text: str) -> str:
    """Nothing shaped like a secret leaves the box in a diagnostics answer."""
    import re
    global _SECRETISH
    if _SECRETISH is None:
        # only "name=value" / "name: value" - a bare word ("Pass --no-hostname" in a journalctl hint) is not a secret
        _SECRETISH = re.compile(r"(?i)\b(pass(word)?|passwd|secret|token|api[_-]?key|authkey)\b(\s*[=:]\s*)\S+")
    return _SECRETISH.sub(lambda m: f"{m.group(1)}{m.group(3)}***", text)


def _cmd(args: list, deadline: float, limit: int = 15) -> str:
    left = deadline - time.monotonic()
    if left <= 1:
        return "(skipped - the diagnostics time budget ran out)"
    try:
        r = subprocess.run(args, capture_output=True, text=True, timeout=min(limit, left), stdin=subprocess.DEVNULL)
        return (r.stdout + (("\n" + r.stderr) if r.stderr.strip() else "")).strip() or "(no output)"
    except FileNotFoundError:
        return f"({args[0]} is not installed on this box)"
    except subprocess.TimeoutExpired:
        return f"({args[0]} did not answer within {int(min(limit, left))} s)"
    except (OSError, subprocess.SubprocessError) as e:
        return f"(could not run {args[0]}: {e})"


def _tail(path: str, n: int = 40) -> str:
    try:
        with open(path, errors="replace") as f:
            return "".join(f.readlines()[-n:]).strip() or "(empty)"
    except OSError as e:
        return f"(cannot read {path}: {e.strerror})"


def _port(host: str, port: int) -> bool:
    import socket
    try:
        with socket.create_connection((host, int(port)), timeout=5):
            return True
    except (OSError, ValueError):
        return False


CERT_REFUSED = ("certificate verify failed", "Rejected by CERT")
COLLECTOR_ETC = "/etc/pscyber-collector"


def _gateway_seen(cfg: dict, deadline: float) -> str:
    """Who signed the certificate the gateway's events port presents to THIS box, beside the CA it
    was told to trust. Read-only: one TLS handshake (as this collector, so mutual TLS completes),
    the certificate written to a temporary file, openssl prints subject and issuer."""
    import socket
    import ssl
    import tempfile
    host, port = str(cfg.get("gateway_host") or ""), cfg.get("gateway_events_port")
    if not (host and port) or deadline - time.monotonic() < 5:
        return "(not checked)"
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE   # we want to SEE it, not trust it
    try:
        ctx.load_cert_chain(f"{COLLECTOR_ETC}/client.crt", f"{COLLECTOR_ETC}/client.key")
    except (OSError, ssl.SSLError):
        pass
    try:
        with socket.create_connection((host, int(port)), timeout=8) as raw, ctx.wrap_socket(raw) as s:
            der = s.getpeercert(binary_form=True)
    except (OSError, ssl.SSLError, ValueError) as e:
        return f"(could not read the certificate: {e})"
    if not der:
        return "(the gateway port presented no certificate)"
    with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as f:
        f.write(ssl.DER_cert_to_PEM_cert(der))
    try:
        seen = _cmd(["openssl", "x509", "-in", f.name, "-noout", "-subject", "-issuer"], deadline, 5)
    finally:
        os.unlink(f.name)
    trusted = _cmd(["openssl", "x509", "-in", f"{COLLECTOR_ETC}/ca.pem", "-noout", "-subject"], deadline, 5)
    issuer = next((ln.split("=", 1)[1].strip() for ln in seen.splitlines() if ln.lower().startswith("issuer")), "")
    ca = trusted.split("=", 1)[1].strip() if "=" in trusted else ""
    verdict = ("The issuer is NOT the SOC's collector CA. Something between this box and the SOC is re-signing\n"
               "the connection - almost always the customer's firewall doing SSL/TLS inspection. The fix is on\n"
               f"that firewall: exempt {host} TCP {port} and {cfg.get('gateway_enroll_port')} from inspection (no-decrypt).\n"
               "It cannot be fixed on this box: the tunnel is mutual TLS, and an inspecting firewall cannot\n"
               "present this collector's own certificate to the SOC.") if issuer and ca and issuer != ca else \
        "The issuer matches the SOC's collector CA - the certificate is ours; check the tunnel log above."
    return f"presented:\n{seen}\n\ntrusted CA on this box:\n{trusted}\n\n{verdict}"


def diagnostics(cfg: dict, platform_url: str, request: str) -> dict:
    from urllib.parse import urlsplit
    deadline = time.monotonic() + DIAG_BUDGET
    out = []

    def add(title, output, ok=None):
        out.append({"title": title, "ok": ok, "output": _redact(output)[-8000:]})

    # 1. Can this box reach the SOC on every port it needs? (the heartbeat's own port obviously works)
    gw = str(cfg.get("gateway_host") or "")
    u = urlsplit(platform_url)
    checks = [(f"platform {u.hostname}:{u.port or 443} (heartbeat)", u.hostname or "", u.port or 443),
              (f"gateway {gw}:{cfg.get('gateway_events_port')} (log events - the tunnel)", gw, cfg.get("gateway_events_port")),
              (f"gateway {gw}:{cfg.get('gateway_enroll_port')} (agent enrolment - the tunnel)", gw, cfg.get("gateway_enroll_port"))]
    lines, all_open = [], True
    for label, host, port in checks:
        good = bool(host and port) and _port(host, port)
        all_open = all_open and good
        lines.append(f"{'open   ' if good else 'BLOCKED'}  {label}")
    if not all_open:
        lines.append("\nA BLOCKED gateway port means the customer's outbound firewall must allow TCP to it from this box.")
    add("Reaching the SOC", "\n".join(lines), all_open)

    # 2. The collector's own services
    units = ("pscyber-tunnel", "wazuh-agent", "rsyslog", "pscyber-responder", "pscyber-heartbeat.timer")
    states = {u_: active(u_) for u_ in units}
    # enabled = started at boot; a DISABLED wazuh-agent was found on a RHEL collector (never started at all)
    enabled = {u_: _cmd(["systemctl", "is-enabled", u_], deadline, 5).splitlines()[0] for u_ in units}
    add("Services", "\n".join(f"{s:<26}{v:<12}{enabled[s]}" for s, v in states.items())
        + f"\n{'snmp trap receiver (162/udp)':<26}{trap_receiver()}",
        all(v == "active" for v in states.values()) and enabled.get("wazuh-agent") == "enabled")

    # 3. The Wazuh agent (relays everything through the tunnel)
    st = _tail(AGENTD_STATE, 30)
    connected = "status='connected'" in st
    add("Wazuh agent", f"{st}\n\n--- wazuh-control status\n{_cmd(['/var/ossec/bin/wazuh-control', 'status'], deadline, 15)}"
        f"\n\n--- service log\n{_cmd(['journalctl', '-u', 'wazuh-agent', '-n', '25', '--no-pager', '-o', 'short-iso'], deadline)}"
        f"\n\n--- /var/ossec/logs/ossec.log (last 40 lines)\n{_tail('/var/ossec/logs/ossec.log')}", connected)

    # 4-6. Logs of the parts that most often explain "not delivering"
    tunnel = _cmd(["journalctl", "-u", "pscyber-tunnel", "-n", "40", "--no-pager", "-o", "short-iso"], deadline)
    if any(k in tunnel for k in CERT_REFUSED):
        # JACCS: every port open, every service up, and the tunnel refusing "CN=Proseth SOC Collector
        # Gateway" - a firewall doing SSL inspection re-signs it with ITS OWN CA. Say who signed what
        # this box was actually handed, so the answer is on the page rather than a guess.
        add("TLS tunnel log", tunnel + "\n\n--- what the gateway port hands THIS box\n" + _gateway_seen(cfg, deadline), False)
    else:
        add("TLS tunnel log", tunnel)
    for unit, title in (("pscyber-responder", "Responder log"), ("pscyber-collector-update", "Last update log")):
        add(title, _cmd(["journalctl", "-u", unit, "-n", "40", "--no-pager", "-o", "short-iso"], deadline))

    # 7. SELinux (RHEL / Rocky / Alma): enforcing + denials naming our programs is a likely cause
    mode = _cmd(["getenforce"], deadline, 5)
    if mode.lower().startswith(("enforcing", "permissive")):
        avc = _cmd(["ausearch", "-m", "avc", "-ts", "today", "-i"], deadline, 20)
        ours = [ln for ln in avc.splitlines() if any(k in ln for k in ("stunnel", "wazuh", "python", "rsyslog", "pscyber"))]
        add("SELinux", f"mode: {mode}\n\n" + ("\n".join(ours[-30:]) if ours else "no denials today naming the tunnel, agent, rsyslog or the collector"),
            False if (ours and mode.lower().startswith("enforcing")) else None)
    else:
        add("SELinux", mode if "not installed" not in mode else "not used on this box")

    # 8. Firewall on this box (site devices and agents -> 514, 162, 1514, 1515, 1520)
    fw = []
    if os.path.exists("/usr/bin/firewall-cmd") or os.path.exists("/bin/firewall-cmd"):
        fw.append("firewalld: " + _cmd(["firewall-cmd", "--state"], deadline, 10))
        fw.append("open ports: " + _cmd(["firewall-cmd", "--list-ports"], deadline, 10))
        fw.append("services: " + _cmd(["firewall-cmd", "--list-services"], deadline, 10))
    if os.path.exists("/usr/sbin/ufw"):
        fw.append("ufw:\n" + _cmd(["ufw", "status"], deadline, 10))
    add("Firewall on this box", "\n".join(fw) or "neither firewalld nor ufw is installed")

    # 9. What listens here
    ss = _cmd(["ss", "-Hlntup"], deadline, 10)
    want = (":514 ", ":162 ", ":1514 ", ":1515 ", ":1520 ")
    add("Listening on this box", "\n".join(ln for ln in ss.splitlines() if any(w in ln + " " for w in want)) or "(none of 514/162/1514/1515/1520)")

    # 10. The box itself
    pretty = os_release()
    libs = ", ".join(f"{m} {'yes' if _importable(m) else 'MISSING'}" for m in ("paramiko", "winrm"))
    add("System", f"OS: {pretty or platform.platform()}\nkernel: {platform.release()}\npython: {platform.python_version()} ({libs})\n\n"
        + _cmd(["df", "-h", "/", "/var"], deadline, 10) + "\n\n" + _cmd(["free", "-m"], deadline, 5))
    return {"request": request, "sections": out}


# ------------------------------------------------------------------ checks (1.10.0+)
# An engineer picked a check on the platform's Site collectors page. The platform sends a check NAME and
# arguments; THIS file decides what runs, re-validates every argument (never trusting the platform's
# check) and runs a fixed argument list - never a shell. Unknown names do nothing. Fix actions are
# limited to the collector's OWN services and run at most once per id (remembered in CHECKS_DONE), so a
# lost answer cannot restart a service twice. Mirrors backend/app/collector_checks.py - change both.
import re as _re

CHECK_BUDGET = 45
CHECKS_DONE = f"{ETC}/checks-done.json"
_UNITS = ("pscyber-tunnel", "wazuh-agent", "rsyslog", "pscyber-responder", "pscyber-heartbeat.timer")
_RESTARTABLE = ("pscyber-tunnel", "wazuh-agent", "rsyslog", "pscyber-responder")
_LOGS = {"ossec": "/var/ossec/logs/ossec.log", "snmptraps": "/var/log/pscyber/snmptraps.log",
         "messages": ("/var/log/messages", "/var/log/syslog")}
_HOST = _re.compile(r"^(?!-)[A-Za-z0-9](?:[A-Za-z0-9-]{0,62})(?:\.[A-Za-z0-9-]{1,63})*\.?$")
_DEVICE = _re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,99}$")
SYSLOG_DIR = "/var/log/pscyber/syslog"


def _v_host(v) -> str:
    import ipaddress
    s = str(v or "").strip()
    try:
        return str(ipaddress.ip_address(s))
    except ValueError:
        pass
    if not s or len(s) > 253 or not _HOST.match(s):
        raise ValueError("not a host name or IP address")
    return s


def _v_port(v) -> int:
    p = int(str(v))
    if not 1 <= p <= 65535:
        raise ValueError("port out of range")
    return p


def _tls_cert(host: str, port: int, cfg: dict, deadline: float) -> tuple[bool | None, str]:
    """Who signed the certificate host:port hands THIS box, and does it chain to the SOC's collector CA.
    Presented as this collector (client certificate) only to the SOC's own gateway."""
    import socket
    import tempfile
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE   # to SEE it, not to trust it
    if host == str(cfg.get("gateway_host") or ""):
        try:
            ctx.load_cert_chain(f"{ETC}/client.crt", f"{ETC}/client.key")
        except (OSError, ssl.SSLError):
            pass
    try:
        with socket.create_connection((host, port), timeout=8) as raw, ctx.wrap_socket(raw, server_hostname=host) as s:
            der, proto = s.getpeercert(binary_form=True), s.version()
    except (OSError, ssl.SSLError, ValueError) as e:
        return False, f"could not complete a TLS handshake with {host}:{port}: {e}"
    if not der:
        return False, f"{host}:{port} presented no certificate"
    with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as f:
        f.write(ssl.DER_cert_to_PEM_cert(der))
    try:
        info = _cmd(["openssl", "x509", "-in", f.name, "-noout", "-subject", "-issuer", "-dates", "-fingerprint", "-sha256"], deadline, 5)
        ours = _cmd(["openssl", "verify", "-CAfile", f"{ETC}/ca.pem", f.name], deadline, 5)
    finally:
        os.unlink(f.name)
    chains = ours.strip().endswith(": OK")
    gw = host == str(cfg.get("gateway_host") or "")
    verdict = ("chains to the SOC's collector CA: YES" if chains else "chains to the SOC's collector CA: NO")
    if gw and not chains:
        verdict += ("\n\nThis is the SOC gateway, and the certificate is NOT signed by the SOC. Something between this box\n"
                    "and the SOC re-signs the connection - almost always the customer's firewall doing SSL/TLS\n"
                    f"inspection. Fix it on that firewall: exempt {host} TCP {cfg.get('gateway_events_port')} and "
                    f"{cfg.get('gateway_enroll_port')} from inspection (no-decrypt).")
    return (chains if gw else None), f"{host}:{port} ({proto})\n{info}\n\n{verdict}"


def _units_after(unit: str, deadline: float, lines: int = 30) -> str:
    return (_cmd(["systemctl", "status", unit, "--no-pager", "-l", "-n", "0"], deadline, 10) + "\n\n--- log\n"
            + _cmd(["journalctl", "-u", unit, "-n", str(lines), "--no-pager", "-o", "short-iso"], deadline, 10))


def _stunnel_conf() -> dict:
    """connect / CAfile / cert / key / checkIP / checkHost of the [wazuh-events] section - what the tunnel uses."""
    out: dict = {}
    try:
        section = ""
        for ln in open(f"{ETC}/stunnel.conf"):
            ln = ln.strip()
            if ln.startswith("["):
                section = ln
            elif section == "[wazuh-events]" and "=" in ln and not ln.startswith(";"):
                k, v = (x.strip() for x in ln.split("=", 1))
                if k in ("connect", "CAfile", "cert", "key", "checkIP", "checkHost"):
                    out[k] = v
    except OSError:
        pass
    return out


def _pkg_versions(deadline: float) -> str:
    import shutil
    if shutil.which("rpm"):
        return _cmd(["rpm", "-q", "stunnel", "openssl", "openssl-libs"], deadline, 10)
    if shutil.which("dpkg-query"):
        return _cmd(["dpkg-query", "-W", "-f", "${Package} ${Version}\n", "stunnel4", "openssl", "libssl3", "libssl3t64"], deadline, 10)
    return "(no rpm or dpkg on this box)"


def _session_ok(sess: str) -> bool:
    s = sess.lower()
    return "verification: ok" in s or "verify return code: 0" in s


def _openssl_session(sc: dict, ca: str, crt: str, key: str, deadline: float) -> tuple[bool, str]:
    """A full TLS session to the gateway the way the tunnel makes it - its CA, client certificate and
    address check - judged by the system OpenSSL, not by stunnel."""
    host, _, port = (sc.get("connect") or "").rpartition(":")
    sargs = ["openssl", "s_client", "-connect", f"{host}:{port}", "-CAfile", ca, "-cert", crt, "-key", key,
             "-verify_return_error", "-brief"]
    if "checkIP" in sc:
        sargs += ["-verify_ip", sc["checkIP"]]
    elif sc.get("checkHost"):
        sargs += ["-verify_hostname", sc["checkHost"]]
    sess = _cmd(sargs, deadline, 15)
    return _session_ok(sess), sess


def _tunnel_selftest(cfg: dict, deadline: float) -> tuple[bool | None, str]:
    """Repeat the tunnel's OWN verification with openssl, and show everything that can make it differ:
    versions (stunnel built for one OpenSSL, running on another), the system crypto policy, SELinux,
    whether our certificates carry key identifiers, plain vs strict verify, and a full TLS session
    (s_client) using the tunnel's own CA, client certificate and address check."""
    import shutil
    import tempfile
    sc = _stunnel_conf()
    host, _, port = (sc.get("connect") or "").rpartition(":")
    if not host or not port.isdigit():
        return False, f"cannot read the tunnel's address from {ETC}/stunnel.conf - is the collector installed?"
    ca, crt, key = sc.get("CAfile", f"{ETC}/ca.pem"), sc.get("cert", f"{ETC}/client.crt"), sc.get("key", f"{ETC}/client.key")
    parts = [f"tunnel: connect {host}:{port}  CAfile {ca}  "
             + (f"checkIP {sc['checkIP']}" if "checkIP" in sc else f"checkHost {sc.get('checkHost', '(none)')}")]
    stunnel = shutil.which("stunnel") or shutil.which("stunnel4") or "stunnel"
    ver = _cmd([stunnel, "-version"], deadline, 10)
    parts.append("--- versions\n" + _cmd(["openssl", "version"], deadline, 5) + "\n"
                 + "\n".join(ln for ln in ver.splitlines() if "OpenSSL" in ln or "stunnel" in ln.lower())[:800]
                 + "\n" + _pkg_versions(deadline))
    policy = _cmd(["update-crypto-policies", "--show"], deadline, 5) if shutil.which("update-crypto-policies") else "(not used on this box)"
    selinux = _cmd(["getenforce"], deadline, 5) if shutil.which("getenforce") else "(not used on this box)"
    parts.append(f"--- crypto policy: {policy}\n--- SELinux: {selinux}")

    # The gateway's certificate, as served to this box
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    import socket
    try:
        with socket.create_connection((host, int(port)), timeout=8) as raw, ctx.wrap_socket(raw, server_hostname=host) as s:
            der = s.getpeercert(binary_form=True)
    except (OSError, ssl.SSLError, ValueError) as e:
        parts.append(f"--- could not complete a TLS handshake with {host}:{port}: {e}")
        return False, "\n\n".join(parts)
    with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as f:
        f.write(ssl.DER_cert_to_PEM_cert(der))
    try:
        ext = lambda p: _cmd(["openssl", "x509", "-in", p, "-noout", "-subject", "-issuer", "-ext",  # noqa: E731
                              "subjectKeyIdentifier,authorityKeyIdentifier,basicConstraints,keyUsage"], deadline, 5)
        parts.append("--- CA file\n" + ext(ca) + "\n--- gateway certificate\n" + ext(f.name))
        plain = _cmd(["openssl", "verify", "-CAfile", ca, f.name], deadline, 5)
        strict = _cmd(["openssl", "verify", "-x509_strict", "-CAfile", ca, f.name], deadline, 5)
        parts.append(f"--- verify (plain):  {plain}\n--- verify (strict): {strict}")
        _, sess = _openssl_session(sc, ca, crt, key, deadline)
    finally:
        os.unlink(f.name)
    keep = [ln for ln in sess.splitlines() if any(w in ln.lower() for w in ("verif", "error", "depth", "protocol", "cipher", "peer",
                                                                             "group", "temp key"))]
    parts.append("--- full TLS session as the tunnel makes it (openssl s_client)\n" + ("\n".join(keep[:25]) or sess[:1500]))

    plain_ok, strict_ok = plain.strip().endswith(": OK"), strict.strip().endswith(": OK")
    sess_ok = _session_ok(sess)
    if not plain_ok:
        v = "The gateway certificate does NOT chain to this box's CA file - re-enrol, or SSL inspection (see 'TLS certificate')."
    elif not sess_ok:
        v = ("The certificate chains, but a full TLS session with the tunnel's settings is REFUSED on this box - this box's\n"
             "OpenSSL / crypto policy is stricter than the SOC's certificates. Send this output to the SOC"
             + (" (strict verify fails too: the SOC must re-issue the gateway certificate with key identifiers)." if not strict_ok else "."))
    else:
        v = ("openssl accepts the gateway with the tunnel's own settings. If the tunnel still says 'certificate verify failed',\n"
             "stunnel itself is at fault - often built for an older OpenSSL than the one installed (see versions).\n"
             "Fix (administrators): 'Update stunnel and OpenSSL' if the distribution has a newer stunnel;\n"
             "otherwise 'Repair the tunnel's certificate check'.")
    parts.append("--- verdict\n" + v)
    return (plain_ok and sess_ok), "\n\n".join(parts)


PIN_FILE = f"{ETC}/gateway-pin.pem"
CA_DIR = f"{ETC}/ca.d"
PIN_MARK = "; pscyber: pinned gateway certificate"


def _presented_pem(host: str, port: int) -> str | None:
    """The certificate host:port hands this box (PEM), read without trusting it."""
    import socket
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=8) as raw, ctx.wrap_socket(raw, server_hostname=host) as s:
            der = s.getpeercert(binary_form=True)
    except (OSError, ssl.SSLError, ValueError):
        return None
    return ssl.DER_cert_to_PEM_cert(der) if der else None


def _verified_by_ca(pem: str, ca: str, deadline: float) -> bool:
    """openssl - which on these boxes accepts the gateway when stunnel does not - is the judge."""
    import tempfile
    with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as f:
        f.write(pem)
    try:
        return _cmd(["openssl", "verify", "-CAfile", ca, f.name], deadline, 5).strip().endswith(": OK")
    finally:
        os.unlink(f.name)


def _write_atomic(path: str, text: str, mode: int = 0o644) -> None:
    tmp = path + ".new"
    with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode), "w") as f:
        f.write(text)
    os.replace(tmp, path)


def _conf_with(original: str, how: str) -> str:
    """The tunnel config with its trust setting replaced in EVERY section. Nothing else changes -
    the address, the client certificate and checkIP/checkHost stay as the installer wrote them."""
    out = []
    for ln in original.splitlines():
        k = ln.split("=", 1)[0].strip() if "=" in ln and not ln.lstrip().startswith(";") else ""
        if k in ("CAfile", "CApath", "verifyChain", "verifyPeer") or ln.strip() == PIN_MARK:
            if k == "CAfile" or k == "CApath":
                if how == "capath":
                    out += [f"CApath = {CA_DIR}", "verifyChain = yes"]
                else:
                    out += [PIN_MARK, f"CAfile = {PIN_FILE}", "verifyChain = no", "verifyPeer = yes"]
            continue
        out.append(ln)
    return "\n".join(out) + "\n"


def _tunnel_verdict(since: float, wait: int = 30) -> str:
    """'accepted', 'rejected' or 'unclear' - from the tunnel's own log after a restart. Pokes the local
    end so the tunnel dials out now rather than at the agent's next retry."""
    import socket
    end, last = time.monotonic() + wait, ""
    while time.monotonic() < end:
        try:
            with socket.create_connection(("127.0.0.1", 1514), timeout=3):
                time.sleep(2)
        except OSError:
            pass
        log = _cmd(["journalctl", "-u", "pscyber-tunnel", "--since", f"@{int(since)}", "--no-pager", "-o", "cat"],
                   time.monotonic() + 10, 10)
        if "Rejected by CERT" in log or "certificate verify failed" in log:
            return "rejected"
        if "Certificate accepted" in log:
            return "accepted"
        last = log
        time.sleep(3)
    # stunnel logs a refusal the moment it happens; dialled out repeatedly and never refused = accepted
    return "accepted" if "s_connect: connected" in last else "unclear"


TUNNEL_PY = "/opt/pscyber-collector/tunnel.py"
TUNNEL_DROPIN = "/etc/systemd/system/pscyber-tunnel.service.d/pscyber-python.conf"


def _python_tunnel(on: bool) -> None:
    """Switch pscyber-tunnel between stunnel (the unit as installed) and tunnel.py (a drop-in)."""
    if on:
        os.makedirs(os.path.dirname(TUNNEL_DROPIN), exist_ok=True)
        _write_atomic(TUNNEL_DROPIN, "# PSCyber: stunnel on this box cannot verify the SOC gateway - written by\n"
                                     "# 'Repair the tunnel's certificate check'. Delete this file and daemon-reload to go back.\n"
                                     f"[Service]\nExecStart=\nExecStart=/usr/bin/python3 {TUNNEL_PY} {ETC}/stunnel.conf\n")
    elif os.path.exists(TUNNEL_DROPIN):
        os.unlink(TUNNEL_DROPIN)
    else:
        return
    subprocess.run(["systemctl", "daemon-reload"], capture_output=True, timeout=60)


def _repair_tunnel(cfg: dict, deadline: float) -> tuple[bool, str]:
    """Admin fix: the tunnel refuses a gateway certificate openssl accepts on this same box (stunnel built
    for an older OpenSSL - RHEL 9.9: stunnel 5.71 for 3.2, running 3.5.9). Try the same trust two other
    ways, keep the first the REAL tunnel accepts, and put the original back if neither does."""
    import glob
    import shutil
    conf_path = f"{ETC}/stunnel.conf"
    try:
        original = open(conf_path).read()
    except OSError as e:
        return False, f"cannot read {conf_path}: {e.strerror} - nothing changed"
    sc = _stunnel_conf()
    host, _, port = (sc.get("connect") or "").rpartition(":")
    ca = f"{ETC}/ca.pem"
    if not host or not port.isdigit():
        return False, f"cannot read the tunnel's address from {conf_path} - nothing changed"
    backup = f"{conf_path}.bak-{time.strftime('%Y%m%d-%H%M%S')}"
    shutil.copy2(conf_path, backup)
    notes = [f"original kept as {backup}"]

    # 1. the same CA, from a hashed directory (a different lookup inside stunnel)
    os.makedirs(CA_DIR, exist_ok=True)
    for old in glob.glob(f"{CA_DIR}/*"):
        os.unlink(old)
    shutil.copy2(ca, f"{CA_DIR}/pscyber-ca.pem")
    h = _cmd(["openssl", "x509", "-in", ca, "-noout", "-hash"], deadline, 5).strip()
    if _re.fullmatch(r"[0-9a-f]{8}", h):
        os.symlink("pscyber-ca.pem", f"{CA_DIR}/{h}.0")
    # 2. the gateway's own certificate - only if openssl says it is signed by OUR CA
    pem = _presented_pem(host, int(port))
    can_pin = bool(pem) and _verified_by_ca(pem, ca, deadline)

    tried = []
    _python_tunnel(False)            # a re-run starts from stunnel again
    for how, label in (("capath", "CA from a hashed directory"), ("pin", "pinned gateway certificate"),
                       ("python", "Python tunnel (same config, verified by the system OpenSSL)")):
        if how == "python":
            if not os.path.exists(TUNNEL_PY):
                tried.append(f"{label}: not tried - {TUNNEL_PY} is missing (press Update)")
                continue
            _write_atomic(conf_path, original)
            _python_tunnel(True)
            subprocess.run(["systemctl", "restart", "pscyber-tunnel"], capture_output=True, timeout=60)
            since = time.time()
            verdict = _tunnel_verdict(since)
            tried.append(f"{label}: {verdict}")
            if verdict == "accepted":
                return True, ("\n".join(notes + tried) + f"\n\nKEPT: {label}. stunnel on this box cannot verify the SOC "
                              "(it finds nothing in its trust store), so pscyber-tunnel now runs the collector's own Python "
                              "tunnel: same addresses, same client certificate, the gateway verified against the SOC's CA "
                              f"and the address check. Drop-in: {TUNNEL_DROPIN}\n\n"
                              + _units_after("pscyber-tunnel", time.monotonic() + 20, 15))
            _python_tunnel(False)
            continue
        if how == "pin":
            if not can_pin:
                tried.append(f"{label}: not tried - the certificate the gateway presents does not verify against the SOC's CA")
                continue
            _write_atomic(PIN_FILE, pem)
        if how == "capath" and not _re.fullmatch(r"[0-9a-f]{8}", h):
            tried.append(f"{label}: not tried - could not hash the CA ({h[:80]})")
            continue
        _write_atomic(conf_path, _conf_with(original, how))
        subprocess.run(["systemctl", "restart", "pscyber-tunnel"], capture_output=True, timeout=60)
        since = time.time()          # after the restart: the old process's refusals must not count
        verdict = _tunnel_verdict(since)
        tried.append(f"{label}: {verdict}")
        if verdict == "accepted":
            return True, ("\n".join(notes + tried) + f"\n\nKEPT: {label}. The tunnel now accepts the SOC gateway."
                          + ("\nThe pin is refreshed by the heartbeat if the SOC re-issues the gateway certificate "
                             "(only to one openssl verifies against the SOC's CA)." if how == "pin" else "")
                          + "\n\n" + _units_after("pscyber-tunnel", time.monotonic() + 20, 15))
    shutil.copy2(backup, conf_path)
    _python_tunnel(False)
    subprocess.run(["systemctl", "restart", "pscyber-tunnel"], capture_output=True, timeout=60)
    return False, ("\n".join(notes + tried) + "\n\nNone was accepted by the tunnel - the ORIGINAL config is back in place."
                   "\nSend this output to the SOC.\n\n" + _units_after("pscyber-tunnel", time.monotonic() + 20, 15))


REPIN_STAMP = f"{ETC}/repin-checked"


def repin_if_needed() -> str | None:
    """On a box using the pinned certificate: when the gateway presents a DIFFERENT certificate that
    openssl verifies against the SOC's CA (the SOC re-issued it), pin that one and restart the tunnel.
    A certificate the CA did not sign is never pinned - that would be trusting whoever answers.
    Checked every 15 minutes, not every beat."""
    try:
        conf = open(f"{ETC}/stunnel.conf").read()
        if PIN_MARK not in conf:
            return None
        if time.time() - os.path.getmtime(REPIN_STAMP) < 900:
            return None
    except FileNotFoundError:
        pass
    except OSError:
        return None
    open(REPIN_STAMP, "w").close()
    sc = _stunnel_conf()
    host, _, port = (sc.get("connect") or "").rpartition(":")
    if not host or not port.isdigit():
        return None
    pem = _presented_pem(host, int(port))
    try:
        current = open(PIN_FILE).read()
    except OSError:
        current = ""
    if not pem or pem.strip() == current.strip():
        return None
    if not _verified_by_ca(pem, f"{ETC}/ca.pem", time.monotonic() + 15):
        return "the gateway presents a certificate NOT signed by the SOC's CA - pin left as it was"
    _write_atomic(PIN_FILE, pem)
    subprocess.run(["systemctl", "restart", "pscyber-tunnel"], capture_output=True, timeout=60)
    return "the SOC re-issued the gateway certificate - pinned the new one and restarted the tunnel"


AUTO_STAMP = f"{ETC}/tunnel-auto-checked"
STUNNEL_REFUSES = ("Rejected by CERT", "Certificate not found in local repository", "certificate verify failed")


def auto_tunnel_fallback() -> str | None:
    """1.11.0+: do by itself what 'Repair the tunnel's certificate check' ends up doing on a box whose
    stunnel cannot verify the SOC (RHEL 9.9: stunnel 5.71 built for OpenSSL 3.2, running on 3.5.9).

    Only when ALL of these hold: the tunnel runs stunnel (no drop-in yet) and is active; its log of the
    last 10 minutes shows it refusing the gateway; and the system OpenSSL, with the tunnel's own CA,
    client certificate and address check, ACCEPTS that same gateway. The last one is what keeps a real
    problem - a firewall re-signing the connection, a wrong CA - from being papered over: then nothing
    changes, because the Python tunnel would refuse it as well. The switch is kept only if the tunnel
    then connects; otherwise stunnel is put back. Tried at most once an hour."""
    if os.path.exists(TUNNEL_DROPIN) or not os.path.exists(TUNNEL_PY):
        return None
    try:
        if time.time() - os.path.getmtime(AUTO_STAMP) < 3600:
            return None
    except OSError:
        pass
    if active("pscyber-tunnel") != "active":
        return None
    log = _cmd(["journalctl", "-u", "pscyber-tunnel", "--since", "-10min", "--no-pager", "-o", "cat"], time.monotonic() + 15, 15)
    if not any(m in log for m in STUNNEL_REFUSES):
        return None
    open(AUTO_STAMP, "w").close()
    sc = _stunnel_conf()
    ok, _ = _openssl_session(sc, f"{ETC}/ca.pem", sc.get("cert", f"{ETC}/client.crt"), sc.get("key", f"{ETC}/client.key"),
                             time.monotonic() + 20)
    if not ok:
        return None          # not stunnel's fault - Diagnostics / Tunnel self-test say what it is
    _python_tunnel(True)
    subprocess.run(["systemctl", "restart", "pscyber-tunnel"], capture_output=True, timeout=60)
    if _tunnel_verdict(time.time()) == "accepted":
        return ("stunnel on this box refused the SOC gateway that OpenSSL accepts (stunnel built for an older OpenSSL) - "
                "switched the tunnel to the collector's Python tunnel, and it connects")
    _python_tunnel(False)
    subprocess.run(["systemctl", "restart", "pscyber-tunnel"], capture_output=True, timeout=60)
    return "stunnel refused the SOC gateway; tried the Python tunnel, which did not connect either - back on stunnel"


# ------------------------------------------------------------------ quantum-safe key exchange (1.14.0+)
# The tunnel's ENCRYPTION is agreed by a key exchange. A classical one (X25519 / P-256) can be recorded today and
# broken later by a quantum computer ("harvest now, decrypt later"); the hybrid X25519MLKEM768 cannot. It needs
# OpenSSL 3.5+ on this box AND on the SOC gateway. Python (the fallback tunnel, the heartbeat) uses OpenSSL's
# own default list, which offers it first from 3.5 on. stunnel before 5.76 forces its OWN list without it - so
# there the tunnel is given an explicit list: stunnel 5.76's own default, ML-KEM first and every classical curve
# after it, so a gateway or path that cannot do ML-KEM still agrees X25519 exactly as before.
PQ_GROUP = "X25519MLKEM768"
PQ_CURVES = "X25519MLKEM768:X25519:P-256:X448:P-521:P-384"
PQ_MARK = "; pscyber: quantum-safe key exchange first, the classical curves after it (collector 1.14.0+)"
PQ_STATE = f"{ETC}/link-crypto.json"
PQ_EVERY = 6 * 3600          # measured this often (one short TLS session to the gateway)
PQ_RETRY = 7 * 24 * 3600     # after a switch-on that did not hold, wait this long before trying again


def _ver(text: str, word: str) -> tuple:
    """(3, 5, 1) from 'Running  with OpenSSL 3.5.1 ...' - the first version after `word`; () when absent."""
    m = _re.search(word + r"\s+(\d+)\.(\d+)(?:\.(\d+))?", text)
    return tuple(int(x) for x in m.groups() if x is not None) if m else ()


def _stunnel_facts(deadline: float) -> dict:
    """stunnel's version, the OpenSSL it was built for and the one it runs with."""
    import shutil
    exe = shutil.which("stunnel") or shutil.which("stunnel4")
    if not exe:
        return {}
    out = _cmd([exe, "-version"], deadline, 10)
    return {"version": _ver(out, "stunnel"), "built": _ver(out, "Compiled with OpenSSL") or _ver(out, "Compiled/running with OpenSSL"),
            "running": _ver(out, "Running  with OpenSSL") or _ver(out, "Running with OpenSSL") or _ver(out, "Compiled/running with OpenSSL")}


def _conf_curves(conf: str) -> str:
    """The `curves` the tunnel config sets ('' = stunnel's own default)."""
    for ln in conf.splitlines():
        s = ln.strip()
        if s and not s.startswith(";") and "=" in s and s.split("=", 1)[0].strip() in ("curves", "curve"):
            return s.split("=", 1)[1].strip()
    return ""


def _conf_with_pq(conf: str) -> str:
    """The tunnel config with PQ_CURVES in EVERY service section (after its last line). Nothing else changes."""
    out, in_section = [], False
    for ln in conf.splitlines():
        if ln.strip().startswith("[") and in_section:
            out += [PQ_MARK, f"curves = {PQ_CURVES}"]
        if ln.strip().startswith("["):
            in_section = True
        out.append(ln)
    if in_section:
        while out and not out[-1].strip():
            out.pop()
        out += [PQ_MARK, f"curves = {PQ_CURVES}"]
    return "\n".join(out) + "\n"


def _pq_session(sc: dict, deadline: float, groups: str | None = PQ_GROUP) -> tuple[bool, str]:
    """A full TLS session to the gateway the way the tunnel makes it, offering ONLY X25519MLKEM768: it completes
    only when this box's OpenSSL AND the gateway both do the quantum-safe exchange and the path carries its larger
    handshake. Errors are as useful as success: 'Error setting groups' = this OpenSSL is older than 3.5.
    groups=None: offer what this box offers BY DEFAULT (OpenSSL defaults + the system crypto policy) - what the
    Python tunnel offers too, since Python's ssl loads the same system configuration."""
    host, _, port = (sc.get("connect") or "").rpartition(":")
    if not host or not port.isdigit():
        return False, "cannot read the tunnel's address"
    args = ["openssl", "s_client", "-connect", f"{host}:{port}"] + (["-groups", groups] if groups else []) + [
            "-CAfile", f"{ETC}/ca.pem", "-cert", sc.get("cert", f"{ETC}/client.crt"), "-key", sc.get("key", f"{ETC}/client.key"),
            "-verify_return_error", "-brief"]
    if "checkIP" in sc:
        args += ["-verify_ip", sc["checkIP"]]
    elif sc.get("checkHost"):
        args += ["-verify_hostname", sc["checkHost"]]
    out = _cmd(args, deadline, 15)
    return _session_ok(out), out


def link_crypto(force: bool = False) -> dict:
    """How the tunnel's keys are agreed, re-measured every PQ_EVERY (or when forced) and cached in PQ_STATE.
    quantum_safe = the gateway accepts X25519MLKEM768 from this box AND the tunnel actually offers it."""
    try:
        cached = json.load(open(PQ_STATE))
    except (OSError, ValueError):
        cached = {}
    if not force and cached.get("checked_at") and time.time() - float(cached["checked_at"]) < PQ_EVERY:
        return cached
    deadline = time.monotonic() + 30
    sc = _stunnel_conf()
    try:
        conf = open(f"{ETC}/stunnel.conf").read()
    except OSError:
        conf = ""
    python_tunnel = os.path.exists(TUNNEL_DROPIN)
    st = {} if python_tunnel else _stunnel_facts(deadline)
    ok, out = _pq_session(sc, deadline)
    openssl = _cmd(["openssl", "version"], deadline, 5).strip()[:80]
    curves = _conf_curves(conf)
    policy = ""
    if python_tunnel:
        # MEASURED, never assumed: on RHEL 9 Python on OpenSSL 3.5 does NOT offer ML-KEM - the system crypto policy
        # leaves it out (lab-proven 2026-12-11, Alma 9). A default s_client loads the same policy, so the group it
        # agrees with the gateway is the group the Python tunnel agrees.
        offers = False
        if ok:
            _, dflt = _pq_session(sc, deadline, groups=None)
            m = _re.search(r"Negotiated TLS1\.3 group:\s*(\S+)", dflt)
            offers = bool(m and m.group(1) == PQ_GROUP)
            if not offers:
                policy = ("the Python tunnel uses this box's DEFAULT key exchange, and this box's crypto policy does not "
                          "include ML-KEM in it (e.g. RHEL 9) - it stays classical; nothing is changed on the box")
        how = f"Python tunnel on {ssl.OPENSSL_VERSION}"
    elif curves:
        offers = PQ_GROUP in curves.split(":") and st.get("running", ()) >= (3, 5)
        how = f"stunnel {'.'.join(map(str, st.get('version', ()))) or '?'} with curves = {curves}"
    else:   # stunnel's own default: ML-KEM only from 5.76, built AND running with OpenSSL 3.5+
        offers = st.get("version", ()) >= (5, 76) and st.get("built", ()) >= (3, 5) and st.get("running", ()) >= (3, 5)
        how = f"stunnel {'.'.join(map(str, st.get('version', ()))) or '?'} (its own default curves)"
    why = policy
    if not ok:
        low = out.lower()
        # OpenSSL 3.0 (Ubuntu 22.04/24.04, Debian 12 - lab-proven): "Call to SSL_CONF_cmd(-groups, X25519MLKEM768)
        # failed ... group 'X25519MLKEM768' cannot be set"; OpenSSL 1.1.1 (RHEL/Alma 8): 'Error with command: "-groups
        # X25519MLKEM768"'; other builds say "Error setting groups"
        why = ("this box's OpenSSL is older than 3.5 - it cannot do the quantum-safe exchange" if "error setting groups" in low
               or "cannot be set" in low or "ssl_conf_cmd(-groups" in low or 'error with command: "-groups' in low
               or "unknown group" in low or "invalid group" in low or "no valid groups" in low
               else "the SOC gateway did not accept the quantum-safe exchange (gateway not yet upgraded, or something "
                    "on the path drops the larger handshake)" if "handshake failure" in low or "alert" in low or "no suitable" in low
               else "no TLS session to the gateway: " + (out.strip().splitlines() or ["(no output)"])[-1][:200])
    res = {"checked_at": int(time.time()), "group": PQ_GROUP if ok and offers else "classical (X25519 / P-256)",
           "quantum_safe": bool(ok and offers), "gateway_accepts": ok, "tunnel_offers": bool(offers),
           "tunnel": "python" if python_tunnel else "stunnel", "how": how, "openssl": openssl, "why": why,
           "switch": cached.get("switch")}
    try:
        _write_atomic(PQ_STATE, json.dumps(res))
    except OSError:
        pass
    return res


def pq_tunnel(state: dict) -> str | None:
    """Switch stunnel's key exchange to PQ_CURVES - only on a box where it is PROVEN to work, and kept only if the
    REAL tunnel then connects; otherwise the original config is put back within the same minute.

    All of these must hold: the tunnel runs stunnel (the Python tunnel already offers ML-KEM by itself), it is
    active and has refused nothing in the last 10 minutes, its config sets no `curves` of its own, stunnel runs
    with OpenSSL 3.5+, its own default does not already offer ML-KEM, and a session from this box offering ONLY
    X25519MLKEM768 was just accepted by the gateway with the tunnel's own CA, certificate and address check. A
    switch-on that did not hold is not retried for PQ_RETRY."""
    import shutil
    if state.get("quantum_safe") or not state.get("gateway_accepts") or state.get("tunnel") != "stunnel":
        return None
    sw = state.get("switch") or {}
    if sw.get("failed_at") and time.time() - float(sw["failed_at"]) < PQ_RETRY:
        return None
    conf_path = f"{ETC}/stunnel.conf"
    try:
        original = open(conf_path).read()
    except OSError:
        return None
    if _conf_curves(original) or active("pscyber-tunnel") != "active":
        return None
    st = _stunnel_facts(time.monotonic() + 15)
    if st.get("running", ()) < (3, 5):
        return None
    log = _cmd(["journalctl", "-u", "pscyber-tunnel", "--since", "-10min", "--no-pager", "-o", "cat"], time.monotonic() + 15, 15)
    if any(m in log for m in STUNNEL_REFUSES):
        return None          # a tunnel with a problem of its own is left to the repair, not changed here
    backup = f"{conf_path}.bak-pq-{time.strftime('%Y%m%d-%H%M%S')}"
    shutil.copy2(conf_path, backup)
    _write_atomic(conf_path, _conf_with_pq(original))
    subprocess.run(["systemctl", "restart", "pscyber-tunnel"], capture_output=True, timeout=60)
    since = time.time()
    verdict = _tunnel_verdict(since)
    if verdict == "accepted" and active("pscyber-tunnel") == "active":
        state["switch"] = {"on_at": int(time.time()), "backup": backup}
        return (f"tunnel switched to the quantum-safe key exchange ({PQ_GROUP} first, classical curves after it) - "
                f"stunnel {'.'.join(map(str, st.get('version', ())))} on OpenSSL {'.'.join(map(str, st['running']))}; "
                f"it connects. Original kept as {backup}")
    shutil.copy2(backup, conf_path)
    subprocess.run(["systemctl", "restart", "pscyber-tunnel"], capture_output=True, timeout=60)
    state["switch"] = {"failed_at": int(time.time()), "verdict": verdict}
    return (f"tried the quantum-safe key exchange on the tunnel; it did not connect ({verdict}) - the original config "
            f"is back and the tunnel runs as before. Not tried again for {PQ_RETRY // 86400} days.")


def quantum_safe_link() -> tuple[dict | None, str | None]:
    """The heartbeat's part: measure (cached), switch on where proven, re-measure after a switch. Never raises."""
    try:
        state = link_crypto()
        note = pq_tunnel(state)
        if note:
            sw = state.get("switch")
            state = link_crypto(force=True)
            state["switch"] = sw
            _write_atomic(PQ_STATE, json.dumps(state))
        return state, note
    except Exception:  # noqa: BLE001 - never let this stop the heartbeat
        return None, None


def _update_tls(deadline: float) -> tuple[bool, str]:
    """Bring stunnel and OpenSSL up to the distribution's current build, then restart the tunnel."""
    import shutil
    if shutil.which("dnf") or shutil.which("yum"):
        pm = shutil.which("dnf") or shutil.which("yum")
        args = [pm, "-y", "upgrade", "stunnel", "openssl", "openssl-libs"]
        env = None
    elif shutil.which("apt-get"):
        subprocess.run(["apt-get", "update", "-q"], capture_output=True, timeout=120,
                       env={**os.environ, "DEBIAN_FRONTEND": "noninteractive"})
        args = ["apt-get", "install", "-y", "-q", "--only-upgrade", "stunnel4", "openssl"]
        env = {**os.environ, "DEBIAN_FRONTEND": "noninteractive"}
    else:
        return False, "no dnf, yum or apt-get on this box - nothing changed"
    before = _pkg_versions(deadline)
    try:
        r = subprocess.run(args, capture_output=True, text=True, timeout=240, env=env, stdin=subprocess.DEVNULL)
        log = (r.stdout + "\n" + r.stderr).strip()
    except subprocess.TimeoutExpired:
        return False, f"{' '.join(args)} did not finish within 240 s - nothing restarted"
    after = _pkg_versions(time.monotonic() + 30)
    subprocess.run(["systemctl", "restart", "pscyber-tunnel"], capture_output=True, timeout=60)
    time.sleep(10)   # let the agent reconnect through it, so the log below shows the outcome
    up = active("pscyber-tunnel") == "active"
    return up, (f"--- before\n{before}\n\n--- after\n{after}\n\n--- {' '.join(args)}\n" + "\n".join(log.splitlines()[-25:])
                + f"\n\npscyber-tunnel restarted - {'running' if up else 'NOT running'}\n\n"
                + _units_after("pscyber-tunnel", time.monotonic() + 20, 20))


def _start_agent(deadline: float) -> tuple[bool, str]:
    """Enable at boot and start - the same as update.sh, for a box that needs it NOW. On RHEL `systemctl
    enable` fails without chkconfig (the agent also ships a SysV script): then make the link it would make."""
    notes = []
    if active("wazuh-agent") == "active" and _cmd(["systemctl", "is-enabled", "wazuh-agent"], deadline, 5).startswith("enabled"):
        return True, "the Wazuh agent is already running and starts at boot - nothing changed"
    en = subprocess.run(["systemctl", "enable", "wazuh-agent"], capture_output=True, text=True, timeout=30)
    if en.returncode == 0:
        notes.append("set to start at boot")
    else:
        unit = _cmd(["systemctl", "show", "-p", "FragmentPath", "--value", "wazuh-agent"], deadline, 5).strip()
        if unit.startswith("/") and os.path.isfile(unit):
            os.makedirs("/etc/systemd/system/multi-user.target.wants", exist_ok=True)
            link = "/etc/systemd/system/multi-user.target.wants/wazuh-agent.service"
            if not os.path.lexists(link):
                os.symlink(unit, link)
            subprocess.run(["systemctl", "daemon-reload"], capture_output=True, timeout=30)
            notes.append(f"set to start at boot (link made by hand - systemctl enable said: {(en.stderr or '').strip()[:200]})")
        else:
            notes.append(f"could NOT set it to start at boot: {(en.stderr or '').strip()[:300]}")
    if active("wazuh-agent") != "active":
        subprocess.run(["systemctl", "start", "wazuh-agent"], capture_output=True, timeout=60)
        time.sleep(5)
    up = active("wazuh-agent") == "active"
    notes.append("running" if up else "did NOT start - its log is below")
    return up, "Wazuh agent: " + "; ".join(notes) + "\n\n" + _units_after("wazuh-agent", deadline) \
        + ("" if up else "\n\n--- ossec.log\n" + _tail("/var/ossec/logs/ossec.log", 30))


def run_check(item: dict, cfg: dict) -> dict:
    """One check -> {id, ok, output}. Anything not understood is refused here, whatever the platform said."""
    deadline = time.monotonic() + CHECK_BUDGET
    kind, a = str(item.get("kind") or ""), item.get("args") if isinstance(item.get("args"), dict) else {}
    ok, out = None, ""
    try:
        if kind == "tls_cert":
            ok, out = _tls_cert(_v_host(a.get("host")), _v_port(a.get("port")), cfg, deadline)
        elif kind == "tcp_port":
            h, p = _v_host(a.get("host")), _v_port(a.get("port"))
            ok = _port(h, p)
            out = f"{h}:{p} - {'OPEN: this box can connect' if ok else 'BLOCKED or nothing listening (no connection within 5 s)'}"
        elif kind == "ping":
            h = _v_host(a.get("host"))
            r = _cmd(["ping", "-c", "4", "-W", "2", "--", h], deadline, 20)
            ok, out = (" 0% packet loss" in r or " 0.0% packet loss" in r), r
        elif kind == "traceroute":
            h = _v_host(a.get("host"))
            import shutil
            args = (["traceroute", "-n", "-w", "2", "-q", "1", "-m", "20", "--", h] if shutil.which("traceroute")
                    else ["tracepath", "-n", "-m", "20", h])
            out = _cmd(args, deadline, 40)
        elif kind == "dns":
            h = _v_host(a.get("host"))
            out = _cmd(["getent", "ahosts", h], deadline, 10)
            ok = out != "(no output)" and not out.startswith("(")
            out = out if ok else f"{h} does not resolve from this box"
        elif kind == "service":
            u = a.get("unit")
            if u not in _UNITS:
                raise ValueError("not one of the collector's services")
            ok, out = active(u) == "active", _units_after(u, deadline, 60)
        elif kind == "log":
            p = _LOGS.get(a.get("log"))
            if p is None:
                raise ValueError("not a known log")
            path = next((x for x in (p if isinstance(p, tuple) else (p,)) if os.path.exists(x)), p if isinstance(p, str) else p[0])
            out = f"--- {path}\n" + _tail(path, 100)
        elif kind == "syslog_source":
            d = str(a.get("device") or "")
            if not _DEVICE.match(d) or ".." in d or "/" in d:
                raise ValueError("not a device address")
            path = f"{SYSLOG_DIR}/{d}.log"
            ok = os.path.exists(path)
            out = (f"--- {path} (last 50 lines; last written {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(os.path.getmtime(path)))})\n"
                   + _tail(path, 50)) if ok else f"nothing received from {d} - no {path} on this box"
        elif kind == "syslog_senders":
            rows = []
            for f in sorted(os.listdir(SYSLOG_DIR)) if os.path.isdir(SYSLOG_DIR) else []:
                if f.endswith(".log"):
                    st = os.stat(f"{SYSLOG_DIR}/{f}")
                    rows.append(f"{f[:-4]:<40} last {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(st.st_mtime))}  {st.st_size // 1024} KB")
            out = "\n".join(rows) or "no device has sent syslog to this box"
        elif kind == "restart":
            u = a.get("unit")
            if u not in _RESTARTABLE:
                raise ValueError("not a restartable collector service")
            subprocess.run(["systemctl", "restart", u], capture_output=True, timeout=60)
            time.sleep(3)
            ok = active(u) == "active"
            out = f"{u} restarted - {'running' if ok else 'NOT running'}\n\n" + _units_after(u, deadline)
        elif kind == "start_agent":
            ok, out = _start_agent(deadline)
        elif kind == "tunnel_selftest":
            ok, out = _tunnel_selftest(cfg, deadline)
        elif kind == "update_tls":
            ok, out = _update_tls(time.monotonic() + 300)
        elif kind == "repair_tunnel":
            ok, out = _repair_tunnel(cfg, time.monotonic() + 120)
        else:
            return {"id": item.get("id"), "ok": False, "output": f"this collector does not know the check '{kind[:40]}' - nothing ran"}
    except ValueError as e:
        return {"id": item.get("id"), "ok": False, "output": f"refused on the box: {e} - nothing ran"}
    except (OSError, subprocess.SubprocessError) as e:
        ok, out = False, f"{out}\n(could not finish: {e})"
    return {"id": item.get("id"), "ok": ok, "output": _redact(out)[-16000:]}


def run_checks(items: list, cfg: dict) -> list:
    """Each id runs at most once on this box - remembered, so a beat whose answer was lost does not
    restart a service a second time; the answer is sent again instead."""
    try:
        done = json.load(open(CHECKS_DONE))
    except (OSError, ValueError):
        done = {}
    answers = []
    for item in items[:3]:
        if not isinstance(item, dict) or not isinstance(item.get("id"), int):
            continue
        key = str(item["id"])
        ans = done.get(key) or run_check(item, cfg)
        done[key] = ans
        answers.append(ans)
    keep = dict(sorted(done.items(), key=lambda kv: int(kv[0]))[-50:])
    try:
        tmp = CHECKS_DONE + ".new"
        with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
            json.dump(keep, f)
        os.replace(tmp, CHECKS_DONE)
    except OSError:
        pass
    return answers


def main(again: bool = True, diag: dict | None = None, checks: list | None = None) -> None:
    cfg = json.load(open(f"{ETC}/config.json"))
    platform_url = cfg.get("platform_url") or open(f"{ETC}/platform_url").read().strip()
    try:
        repin = repin_if_needed() if again else None   # 1.10.2+: only boxes the repair pinned
    except Exception:  # noqa: BLE001 - never let this stop the heartbeat
        repin = None
    try:
        auto = auto_tunnel_fallback() if again else None   # 1.11.0+: stunnel that cannot verify the SOC
    except Exception:  # noqa: BLE001
        auto = None
    pq_note = None
    if again:
        link, pq_note = quantum_safe_link()   # 1.14.0+: measured every 6 h; switched on only where proven
    else:
        try:
            link = json.load(open(PQ_STATE))
        except (OSError, ValueError):
            link = None
    sources = []
    try:
        for f in os.listdir("/var/log/pscyber/syslog"):
            if not f.endswith(".log"):
                continue  # rotated copies (.log.1, .gz) and a set-aside .backlog are not devices
            p = f"/var/log/pscyber/syslog/{f}"
            sources.append({"device": f.removesuffix(".log"), "bytes": os.path.getsize(p)})
    except OSError:
        pass
    traps = os.path.getsize("/var/log/pscyber/snmptraps.log") if os.path.exists("/var/log/pscyber/snmptraps.log") else 0
    facts = {
        # 1.3.1+: traps are received by the responder itself (snmptrapd is switched off on purpose) -
        # what matters is that something listens on UDP 162
        "services": {**{u: active(u) for u in ("pscyber-tunnel", "wazuh-agent", "rsyslog", "pscyber-responder")},
                     "snmp trap receiver (162/udp)": trap_receiver()},
        "wazuh_agent": agent_state(),
        "syslog_sources": sorted(sources, key=lambda s: -s["bytes"])[:50],
        "syslog_source_count": len(sources),
        "agent_peers": agent_peers(),  # site Wazuh agents relayed through this box (1.3.3+)
        "snmptrap_log_bytes": traps,
        # Which host types the responder can reach from here: SSH needs paramiko, WinRM pywinrm.
        "responder_libs": {m: _importable(m) for m in ("paramiko", "winrm")},
        # 1.2.0+: this box is the site's Ansible control node (approved playbooks only).
        "ansible": ansible_version(),
        "os": platform.platform(),
        "os_name": os_release(),       # 1.14.1+: the distribution and release, shown on the Collectors page
        "openssl": _openssl_version(), # 1.14.1+: decides whether the link can be quantum-safe (3.5+)
        "system": system(),
        "feeds": feeds(),
        "platform_url": platform_url,  # the address this collector reaches the platform at (1.2.4+)
        "tunnel_pin": repin,           # 1.10.2+: a note when the pinned gateway certificate was refreshed
        "tunnel_auto": auto,           # 1.11.0+: a note when the tunnel switched to the Python tunnel by itself
        "tunnel_pq": pq_note,          # 1.14.0+: a note when the tunnel switched to the quantum-safe key exchange
        "link_crypto": link,           # 1.14.0+: how the tunnel's keys are agreed (quantum-safe or classical)
        "site_ip": site_ip(),  # the address site machines use to reach THIS box (1.2.7+)
        "lockdown": lockdown("status"),  # are interactive logins closed on this box (1.8.0+)
        "agent_buffer": agent_buffer(),  # the Wazuh agent's log rate limit and how full its queue is (1.9.0+)
        "log_guard": log_guard(),        # disk kept free, gaps noted and sent again (1.13.0+, logguard.py)
    }
    if diag:
        facts["diagnostics"] = diag  # the answer to the platform's Diagnostics request (1.9.1+)
    if checks:
        facts["checks"] = checks     # answers to the checks an engineer ran from the platform (1.10.0+)
    if os.path.exists(f"{ETC}/platform.pem"):
        # Pinned: only the exact certificate saved at install is trusted. The name
        # check is off because a "public" collector reaches the platform through a
        # NAT address that is not in that certificate - the pin is the stronger check.
        ctx = ssl.create_default_context(cafile=f"{ETC}/platform.pem")  # NOSONAR - pinned certificate, see above
        ctx.check_hostname = False  # NOSONAR - the certificate is pinned (only this exact one is trusted); see above
    else:
        # No pin saved at install: verify like any client - the system's CAs and the platform's name.
        # (It used to accept ANY certificate here, so a man in the middle could read the collector's secret.)
        ctx = ssl.create_default_context()  # NOSONAR - full verification: system CAs + hostname
    req = urllib.request.Request(
        f"{platform_url}/api/collectors/heartbeat",
        data=json.dumps({"version": open("/opt/pscyber-collector/VERSION").read().strip(), "facts": facts}).encode(),
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {cfg['api_secret']}"}, method="POST")
    try:
        resp = urllib.request.urlopen(req, timeout=15, context=ctx)
    except urllib.error.URLError as e:
        # The platform now shows a PUBLIC certificate for its name (Certificates page, 1.2.4+): accepted
        # only verified by the system's trusted CAs AND for the platform's hostname - never "any".
        if not isinstance(getattr(e, "reason", None), ssl.SSLCertVerificationError):
            raise
        resp = urllib.request.urlopen(req, timeout=15, context=ssl.create_default_context())  # NOSONAR - full verification
    with resp as r:
        reply = json.loads(r.read() or b"{}")
    # The SOC may change the site-agent enrolment password; keep ours current so
    # `pscyber-collector site-agent-command` always prints the working one.
    pw = reply.get("site_agent_enroll_password")
    if pw is not None and pw != cfg.get("site_agent_enroll_password"):
        cfg["site_agent_enroll_password"] = pw
        tmp = f"{ETC}/config.json.new"
        with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
            json.dump(cfg, f, indent=1)
        os.replace(tmp, f"{ETC}/config.json")
    want = str(reply.get("platform_url") or "").rstrip("/")
    if want and want != platform_url.rstrip("/"):
        move_platform(cfg, want, ctx)
    if reply.get("update"):
        start_update()
    acted = False
    if isinstance(reply.get("lockdown"), dict):
        apply_lockdown(reply["lockdown"])
        acted = True
    if isinstance(reply.get("agent_buffer"), dict):
        apply_buffer(reply["agent_buffer"])
        acted = True
    answer = None
    rid = reply.get("diagnostics")
    if isinstance(rid, str) and rid and again:
        answer = diagnostics(cfg, platform_url, rid[:40])
        acted = True
    results = None
    if isinstance(reply.get("checks"), list) and reply["checks"] and again:
        results = run_checks(reply["checks"], cfg)
        acted = True
    if acted and again:
        main(again=False, diag=answer, checks=results)  # report the result now, not in a minute


def _reach(url: str, ctx: ssl.SSLContext) -> bool:
    """Can the platform be reached - and trusted - at this address? The same trust as the heartbeat:
    the pinned certificate, or a public one verified by the system CAs for that name."""
    for c in (ctx, ssl.create_default_context()):
        try:
            with urllib.request.urlopen(f"{url}/api/health", timeout=15, context=c) as r:
                return r.status == 200
        except urllib.error.URLError as e:
            if not isinstance(getattr(e, "reason", None), ssl.SSLCertVerificationError):
                return False
        except Exception:  # noqa: BLE001
            return False
    return False


def move_platform(cfg: dict, url: str, ctx: ssl.SSLContext) -> None:
    """The SOC chose another address for this collector (private / public by name / public by IP).
    Moved only once the platform answers - and is trusted - there, so a wrong address never cuts the
    collector off: it keeps the old one and the platform shows it has not moved yet."""
    if not url.startswith("https://") or not _reach(url, ctx):
        return
    cfg["platform_url"] = url
    tmp = f"{ETC}/config.json.new"
    with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
        json.dump(cfg, f, indent=1)
    os.replace(tmp, f"{ETC}/config.json")
    with open(f"{ETC}/platform_url.new", "w") as f:
        f.write(url + "\n")
    os.replace(f"{ETC}/platform_url.new", f"{ETC}/platform_url")
    # the responder reads the address on each request; restart it so nothing keeps the old one
    subprocess.run(["systemctl", "restart", "pscyber-responder"], capture_output=True, timeout=30)


def start_update() -> None:
    """The platform's Update button. Hand the work to its OWN transient unit and return:
    update.sh restarts this timer and the responder, and anything inside their cgroups
    would be killed half way through replacing the software. A fixed unit name makes a
    second request while one is running fail instead of racing it. Success is proven by
    the next heartbeat reporting the new version, not by this call."""
    subprocess.run(["systemd-run", "--unit=pscyber-collector-update", "--collect", "--no-block",
                    "/usr/local/sbin/pscyber-collector-update"], capture_output=True, timeout=15)


if __name__ == "__main__":
    main()
