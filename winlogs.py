#!/usr/bin/env python3
"""PSCyber Site Collector - Windows event logs WITHOUT an agent on the Windows server (collector 1.12.0+).

Every minute, for each Windows server set up with winlogs.sh, this logs in over WinRM (the same pywinrm the responder
uses) and reads the event logs' NEW records with Windows' own `wevtutil` - Security, System, PowerShell, Defender,
Sysmon if installed, Task Scheduler - then hands each one to THIS collector's Wazuh agent exactly as a Windows agent
sends it: an EventChannel message, {"Message": <rendered text>, "Event": <the event's XML>}, on the agent's local
queue. The manager decodes it with Wazuh's own windows_eventchannel decoder, so every stock Windows rule applies
(proven live 2026-12-02: a 4625 pulled from a Windows Server 2025 raised rule 60122, labelled with the customer, the
real computer name, user and source address).

Why the agent queue and not a file: a JSON file read by the agent reaches the manager as an ordinary log, and no
Windows rule matches it. Only the EventChannel message type does.

Why wevtutil and not PowerShell: the first version ran a PowerShell script, which Windows' own script-block logging
recorded - and Wazuh rule 91809 (level 10, "PowerShell may be using Base64 decoding") fired on it every minute.
wevtutil runs no script, so the pull itself raises nothing but an ordinary logon.

    python3 winlogs.py                    # one pull of every configured server (the timer runs this every minute)
    python3 winlogs.py --test CONF SECRET # winlogs.sh: log in, read the newest record of each log, send nothing

Per server: /etc/pscyber-collector/winlogs/<host>.json (host, user, port, channels) and <host>.secret (the password,
root 0600) - never on a command line. The cursor (last record sent, per log) is in winlogs-state.json, so nothing is
sent twice and nothing is skipped; a first pull starts 5 minutes back, never with the server's whole history.
"""
from __future__ import annotations

import html
import json
import os
import re
import socket
import sys
import time
from datetime import datetime, timezone

DIR = "/etc/pscyber-collector/winlogs"
STATE_FILE = "/etc/pscyber-collector/winlogs-state.json"
QUEUE = "/var/ossec/queue/sockets/queue"
DEFAULT_CHANNELS = ["Security", "System", "Microsoft-Windows-PowerShell/Operational",
                    "Microsoft-Windows-Windows Defender/Operational", "Microsoft-Windows-Sysmon/Operational",
                    "Microsoft-Windows-TaskScheduler/Operational"]
CHANNEL_RX = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._/-]{0,200}$")   # goes on a command line, quoted - nothing else allowed
MAX_PER_CHANNEL = 2000        # per log per minute; a backlog is worked off over the next minutes, in order
FIRST_MS = 5 * 60 * 1000      # a server's first pull reaches back 5 minutes
MAX_MSG = 60000               # one queue message; an over-long rendered text is cut, the XML (what rules read) is kept
PACE = 0.002                  # ~500 events/s at most into the agent - under the collector's log-rate limit
RETRY_MISSING = 3600          # a log the server does not have (no Sysmon) is asked again once an hour
EVENT_RX = re.compile(r"<Event xmlns=.*?</Event>", re.S)
RECORD_RX = re.compile(r"<EventRecordID>(\d+)</EventRecordID>")
RENDER_RX = re.compile(r"<RenderingInfo\b.*?</RenderingInfo>", re.S)
MESSAGE_RX = re.compile(r"<Message>(.*?)</Message>", re.S)
MISSING_CODES = (15007,)      # "The specified channel could not be found."
AGENTD_STATE = "/var/ossec/var/run/wazuh-agentd.state"
OSSEC_CONF = "/var/ossec/etc/ossec.conf"
READY_FILL = 0.5              # 1.13.0: pull only while the agent's queue is under half full
CHECK_EVERY = 200             # ... and look again every this many events


def agent_ready() -> str:
    """'' when this collector's Wazuh agent can take more events now - else why not. Events handed to an agent that
    is stopped, cut off from the SOC with a full queue, or over its rate limit are DROPPED; left on the Windows
    server they are not (the cursor stays put and the next pull starts there)."""
    try:
        st = os.stat(AGENTD_STATE)
        vals = dict(ln.strip().split("=", 1) for ln in open(AGENTD_STATE) if "=" in ln and not ln.startswith("#"))
    except (OSError, ValueError):
        return "the Wazuh agent is not running"
    if time.time() - st.st_mtime > 30:
        return "the Wazuh agent is not running"
    vals = {k: v.strip().strip("'") for k, v in vals.items()}
    if vals.get("status") != "connected":
        return f"the Wazuh agent is {vals.get('status') or 'not connected'} to the SOC"
    queue = 5000
    try:
        m = re.search(r"<client_buffer>.*?<queue_size>\s*(\d+)\s*</queue_size>.*?</client_buffer>", open(OSSEC_CONF).read(), re.S)
        queue = max(1, int(m.group(1))) if m else 5000
    except OSError:
        pass
    used = int(vals.get("msg_buffer") or 0) if (vals.get("msg_buffer") or "0").isdigit() else 0
    if used >= READY_FILL * queue:
        return f"the Wazuh agent's queue is {100 * used // queue}% full"
    return ""


def log(msg: str) -> None:
    print(msg, flush=True)


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def load_json(path: str, default):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return default


def save_state(st: dict) -> None:
    tmp = STATE_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(st, fh)
    os.chmod(tmp, 0o600)
    os.replace(tmp, STATE_FILE)


def servers() -> list[tuple[dict, str]]:
    out = []
    try:
        names = sorted(os.listdir(DIR))
    except OSError:
        return out
    for n in names:
        if not n.endswith(".json"):
            continue
        cfg = load_json(os.path.join(DIR, n), None)
        try:
            with open(os.path.join(DIR, n[:-5] + ".secret"), encoding="utf-8") as fh:
                pw = fh.read().rstrip("\n")
        except OSError:
            pw = ""
        if isinstance(cfg, dict) and cfg.get("host") and pw:
            out.append((cfg, pw))
    return out


def channels(cfg: dict) -> list[str]:
    return [c for c in (cfg.get("channels") or DEFAULT_CHANNELS) if CHANNEL_RX.match(c)]


class Server:
    """One WinRM shell on one Windows server for the length of one pull."""

    def __init__(self, cfg: dict, pw: str):
        from winrm.protocol import Protocol
        port = int(cfg.get("port") or 5985)
        scheme = "https" if port == 5986 else "http"
        self.p = Protocol(f"{scheme}://{cfg['host']}:{port}/wsman", transport=cfg.get("transport") or "ntlm",
                          username=cfg["user"], password=pw, server_cert_validation="ignore",
                          read_timeout_sec=120, operation_timeout_sec=100)
        self.shell = self.p.open_shell(codepage=65001)

    def wevtutil(self, *args: str) -> tuple[str, str, int]:
        cid = self.p.run_command(self.shell, "wevtutil", list(args))
        try:
            out, err, rc = self.p.get_command_output(self.shell, cid)
        finally:
            self.p.cleanup_command(self.shell, cid)
        return out.decode("utf-8", "replace"), err.decode("utf-8", "replace"), rc

    def newest(self, ch: str) -> int | None:
        """The newest record number of a log, 0 if it is empty, None if the server has no such log."""
        out, err, rc = self.wevtutil("qe", f'"{ch}"', "/c:1", "/rd:true", "/f:xml")
        if rc in MISSING_CODES:
            return None
        if rc != 0:
            raise RuntimeError(f"{ch}: wevtutil exit {rc}: {' '.join(err.split())[:200]}")
        m = RECORD_RX.search(out)
        return int(m.group(1)) if m else 0

    def after(self, ch: str, record: int, limit: int) -> list[tuple[int, str, str]]:
        """The next records of a log, OLDEST first (so a limit pages correctly): (record, message, event xml)."""
        q = f"*[System[EventRecordID>{record}]]" if record else f"*[System[TimeCreated[timediff(@SystemTime) <= {FIRST_MS}]]]"
        out, err, rc = self.wevtutil("qe", f'"{ch}"', f'"/q:{q}"', f"/c:{limit}", "/f:RenderedXml")
        if rc != 0:
            raise RuntimeError(f"{ch}: wevtutil exit {rc}: {' '.join(err.split())[:200]}")
        res = []
        for ev in EVENT_RX.findall(out):
            r = RECORD_RX.search(ev)
            if not r:
                continue
            m = MESSAGE_RX.search(ev)
            res.append((int(r.group(1)), html.unescape(m.group(1)) if m else "", RENDER_RX.sub("", ev)))
        return res

    def close(self) -> None:
        try:
            self.p.close_shell(self.shell)
        except Exception:  # noqa: BLE001 - the shell times out on its own
            pass


DATA_RX = re.compile(r"<Data Name='(\w+)'>([^<]*)</Data>")
EVENTID_RX = re.compile(r"<EventID[^>]*>(\d+)</EventID>")


def bare(name: str) -> str:
    """'CORP\\svc-pscyber-logs' / 'svc-pscyber-logs@corp.local' -> 'svc-pscyber-logs' (Windows compares case-blind)."""
    return name.split("\\")[-1].split("@")[0].strip().lower()


def own_noise(xml: str, account: str, me: str) -> bool:
    """The pull's OWN footprint on the server - dropped here so the SOC does not get it every minute:
    the network logon/logoff of the puller's account FROM THIS COLLECTOR, and the wevtutil process (with its console
    host) that account starts. Narrow on purpose: the same account logging on from anywhere else, any failed logon,
    and any other program it runs are all still sent."""
    m = EVENTID_RX.search(xml)
    if not m:
        return False
    eid = int(m.group(1))
    if eid not in (4624, 4634, 4672, 4688, 4689):
        return False
    d = {k: html.unescape(v) for k, v in DATA_RX.findall(xml)}
    acct = bare(account)
    if eid == 4624:
        return bare(d.get("TargetUserName", "")) == acct and d.get("LogonType") == "3" and d.get("IpAddress") == me
    if eid == 4634:
        return bare(d.get("TargetUserName", "")) == acct and d.get("LogonType") == "3"
    if eid == 4672:
        return bare(d.get("SubjectUserName", "")) == acct
    proc0 = (d.get("NewProcessName") or "").lower()
    if proc0.endswith("\\winrshost.exe") and bare(d.get("TargetUserName", "")) == acct:
        return True     # Windows starts the WinRM host as the machine, FOR our account's session
    if bare(d.get("SubjectUserName", "")) != acct:
        return False
    # WinRM runs each command as winrshost.exe -> cmd.exe /c wevtutil ... (+ conhost.exe). Only that chain, only this
    # account; cmd.exe only when the command line Windows recorded is our query (or none was recorded).
    proc = (d.get("NewProcessName") or d.get("ProcessName") or "").lower()
    parent = (d.get("ParentProcessName") or "").lower()
    cmdline = (d.get("CommandLine") or "").lower()
    if proc.endswith("\\wevtutil.exe") or proc.endswith("\\winrshost.exe"):
        return True
    if proc.endswith("\\cmd.exe"):
        return parent.endswith("\\winrshost.exe") and (not cmdline or "wevtutil qe" in cmdline)
    if proc.endswith("\\conhost.exe"):
        return parent.endswith(("\\cmd.exe", "\\wevtutil.exe", "\\winrshost.exe"))
    return False


def my_address(host: str, port: int) -> str:
    """The address this collector reaches the server from - what the server records as the logon's source."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((host, port))
        return s.getsockname()[0]
    except OSError:
        return ""
    finally:
        s.close()


def message(m: str, x: str) -> bytes:
    body = {"Message": m or "", "Event": x}
    raw = json.dumps(body)
    if len(raw) > MAX_MSG:
        cut = max(0, len(m or "") - (len(raw) - MAX_MSG) - 32)
        body["Message"] = (m or "")[:cut] + " [cut by PSCyber collector]"
        raw = json.dumps(body)
    return ("f:EventChannel:" + raw).encode("utf-8")


def pull_one(cfg: dict, pw: str, hs: dict, sock) -> str:
    cursor = hs.setdefault("cursor", {})
    missing = hs.setdefault("missing", {})
    now = time.time()
    chans = [c for c in channels(cfg) if now - float(missing.get(c, 0)) > RETRY_MISSING]
    if not chans:
        return "nothing to ask this minute"
    why = agent_ready()
    if why:
        hs["waiting"] = f"{now_iso()} {why}"
        return f"waiting - {why}; the events stay on the server and are read from where it stopped"
    hs.pop("waiting", None)
    me = my_address(cfg["host"], int(cfg.get("port") or 5985))
    srv = Server(cfg, pw)
    sent, too_big, own, problems = 0, 0, 0, []
    paused = False
    try:
        for ch in chans:
            if paused:
                break
            try:
                newest = srv.newest(ch)
                if newest is None:
                    missing[ch] = now          # e.g. no Sysmon on this server - not a fault, asked again in an hour
                    continue
                missing.pop(ch, None)
                last = int(cursor.get(ch, 0))
                if last > newest:
                    last = 0                   # the log was cleared: record numbers started again (rule 63103 reports it)
                if last and last == newest:
                    continue
                for rec, msg, xml in srv.after(ch, last, MAX_PER_CHANNEL):
                    if sent and sent % CHECK_EVERY == 0:
                        why = agent_ready()
                        if why:              # stop here: the rest stays on the server for the next pull
                            hs["waiting"] = f"{now_iso()} {why}"
                            problems.append(f"paused - {why}")
                            paused = True
                            break
                    last = max(last, rec)
                    if own_noise(xml, cfg["user"], me):
                        own += 1
                        continue
                    data = message(msg, xml)
                    if len(data) > 65000:
                        too_big += 1
                    else:
                        sock.sendto(data, QUEUE)
                        sent += 1
                        time.sleep(PACE)
                if last:
                    cursor[ch] = last
                elif newest and not paused:
                    cursor[ch] = newest        # nothing in the first 5 minutes: start from what is there now
            except RuntimeError as e:
                problems.append(str(e))
    finally:
        srv.close()
    hs["sent"] = int(hs.get("sent", 0)) + sent
    hs["own_dropped"] = int(hs.get("own_dropped", 0)) + own
    hs["last_ok"] = now_iso()
    hs["last_problem"] = "; ".join(problems)[:500]
    note = f"{sent} event(s)" + (f" ({own} of the pull's own logon/wevtutil left out)" if own else "")
    if too_big:
        note += f", {too_big} too large to send"
    if problems:
        note += " - " + "; ".join(problems)[:300]
    return note


def main() -> int:
    if len(sys.argv) >= 4 and sys.argv[1] == "--test":
        cfg = load_json(sys.argv[2], {})
        with open(sys.argv[3], encoding="utf-8") as fh:
            pw = fh.read().rstrip("\n")
        srv = Server(cfg, pw)
        readable, security_ok = 0, None
        try:
            for ch in channels(cfg):
                try:
                    n = srv.newest(ch)
                except RuntimeError as e:
                    print(f"    -- {e}")
                    if ch == "Security":
                        security_ok = False
                    continue
                if n is None:
                    print(f"    -- {ch}: not on this server (fine - e.g. no Sysmon)")
                    continue
                readable += 1
                security_ok = True if ch == "Security" else security_ok
                print(f"    ok {ch}: readable (newest record {n})")
        finally:
            srv.close()
        if security_ok is False:
            print("ERROR: the Security log cannot be read - add the account to the server's 'Event Log Readers' group")
            return 2
        return 0 if readable else 2
    hosts = servers()
    if not hosts:
        log("no Windows servers set up (winlogs.sh adds one)")
        return 0
    st = load_json(STATE_FILE, {"hosts": {}})
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    for cfg, pw in hosts:
        hs = st["hosts"].setdefault(cfg["host"], {})
        try:
            log(f"{cfg['host']}: {pull_one(cfg, pw, hs, sock)}")
        except Exception as e:  # noqa: BLE001 - one server down never stops the others
            hs["last_problem"] = f"{now_iso()} {type(e).__name__}: {str(e)[:300]}"
            log(f"{cfg['host']}: FAILED - {hs['last_problem']}")
        save_state(st)   # after each server: a crash later never re-sends what this one already sent
    return 0


if __name__ == "__main__":
    sys.exit(main())
