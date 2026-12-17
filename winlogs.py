#!/usr/bin/env python3
"""PSCyber Site Collector - Windows event logs WITHOUT an agent on the Windows server (collector 1.12.0+).

Every minute, for each Windows server set up with winlogs.sh, this reads the event logs' NEW records one of two ways:
  method "rpc" (1.17.0+, READ-ONLY - the recommended one): the Event Log service's own remote protocol, as an account
    that is only in "Event Log Readers" - no WinRM, nothing runs on the server (RpcServer, binxml.py);
  method "winrm" (the original): logs in over WinRM (the same pywinrm the responder uses) and runs Windows' own
    `wevtutil` - Security, System, PowerShell, Defender,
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


RPC_VENV = "/opt/pscyber-collector/rpc-venv"   # winlogs.sh puts impacket here when the distribution has no package


def _impacket_path() -> None:
    """impacket from the distribution (python3-impacket) if it is there, else from winlogs.sh's own venv - installed
    only on a collector that uses the read-only method, so nothing else on the box changes."""
    try:
        import impacket  # noqa: F401
    except ImportError:
        import glob
        for p in glob.glob(f"{RPC_VENV}/lib/python3*/site-packages"):
            if p not in sys.path:
                sys.path.append(p)


def split_account(account: str) -> tuple[str, str]:
    """'CORP\\svc' -> ('svc', 'CORP'); 'svc@corp.local' -> ('svc', 'corp.local'); 'svc' -> ('svc', '')."""
    if "\\" in account:
        dom, user = account.split("\\", 1)
        return user, dom
    if "@" in account:
        user, dom = account.split("@", 1)
        return user, dom
    return account, ""


class RpcServer:
    """1.17.0: the READ-ONLY way. The Windows Event Log service's own remote protocol (MS-EVEN6, what Event Viewer uses
    to open another computer's log), over RPC with packet privacy, as an account that is ONLY in "Event Log Readers".
    No WinRM, no shell, nothing runs on the server: Windows itself refuses that account everything but reading logs
    (proven on a Windows Server 2022 DC: shares, services, registry, tasks and clearing a log all access-denied).
    Firewall: the server's built-in group "Remote Event Log Management", opened to this collector only."""

    BATCH = 200
    NO_MORE = (0x103, 0x5B4)          # ERROR_NO_MORE_ITEMS, ERROR_TIMEOUT: the query has nothing more right now
    NOT_FOUND = (15007, 0x3A9F)       # ERROR_EVT_CHANNEL_NOT_FOUND

    def __init__(self, cfg: dict, pw: str):
        _impacket_path()
        from impacket.dcerpc.v5 import epm, even6, transport
        from impacket.dcerpc.v5.rpcrt import RPC_C_AUTHN_LEVEL_PKT_PRIVACY
        self.even6 = even6
        user, dom = split_account(cfg["user"])
        binding = epm.hept_map(cfg["host"], even6.MSRPC_UUID_EVEN6, protocol="ncacn_ip_tcp")
        t = transport.DCERPCTransportFactory(binding)
        t.set_credentials(user, pw, dom)
        t.set_connect_timeout(15)
        self.dce = t.get_dce_rpc()
        self.dce.set_auth_level(RPC_C_AUTHN_LEVEL_PKT_PRIVACY)    # signed AND encrypted
        self.dce.connect()
        self.dce.bind(even6.MSRPC_UUID_EVEN6)

    @staticmethod
    def _code(e: Exception) -> int:
        c = getattr(e, "error_code", None)
        if c is None:
            m = re.search(r"code: (0x[0-9a-fA-F]+)", str(e))
            c = int(m.group(1), 16) if m else -1
        return c & 0xFFFF if c and c > 0xFFFF and (c >> 16) == 0x8007 else c

    def _query(self, ch: str, xpath: str, newest_first: bool):
        e6 = self.even6
        flags = e6.EvtQueryChannelName | (e6.EvtReadNewestToOldest if newest_first else e6.EvtReadOldestToNewest)
        try:
            return e6.hEvtRpcRegisterLogQuery(self.dce, ch + "\x00", flags, xpath + "\x00")["Handle"]
        except Exception as e:  # noqa: BLE001
            if self._code(e) in self.NOT_FOUND:
                return None
            raise RuntimeError(f"{ch}: the Event Log service refused the query ({str(e).splitlines()[0][:160]}) - "
                               "is the account in 'Event Log Readers'?") from None

    def _next(self, handle, n: int) -> list[str]:
        """Up to n records of an open query, as XML.

        ONE EvtRpcQueryNext request, sent here - NOT impacket's hEvtRpcQueryNext: that helper (0.13.0 and 0.13.1)
        calls dce.request() once before its loop and again inside it and returns only the second answer, so every
        other batch was thrown away - half of all events lost, and nothing at all when fewer than n were waiting
        (found live 2026-12-17 on a Server 2019: ask 3 after record 260 -> 264, 265, 266; the next ask -> 270...)."""
        import binxml
        req = self.even6.EvtRpcQueryNext()
        req["LogQuery"] = handle
        req["NumRequestedRecords"] = n
        req["TimeOutEnd"] = 5000
        req["Flags"] = 0
        try:
            r = self.dce.request(req)
        except Exception as e:  # noqa: BLE001
            if self._code(e) in self.NO_MORE:
                return []
            raise
        buf = b"".join(r["ResultBuffer"])
        out = []
        for o, s in zip(r["EventDataIndices"], r["EventDataSizes"]):
            o, s = int(o["Data"]), int(s["Data"])
            try:
                out.append(binxml.record_xml(buf[o:o + s]))
            except binxml.BinXmlError as e:
                out.append("")              # counted by the caller; the cursor still moves past it
                log(f"    a record could not be read: {e}")
        return out

    def _close(self, handle) -> None:
        try:
            self.even6.hEvtRpcClose(self.dce, handle)
        except Exception:  # noqa: BLE001 - the server drops it with the connection anyway
            pass

    def newest(self, ch: str) -> int | None:
        h = self._query(ch, "*", newest_first=True)
        if h is None:
            return None
        try:
            got = self._next(h, 1)
        finally:
            self._close(h)
        m = RECORD_RX.search(got[0]) if got else None
        return int(m.group(1)) if m else 0

    def after(self, ch: str, record: int, limit: int) -> list[tuple[int, str, str]]:
        """Every record after `record` (none yet: the last FIRST_MS), oldest first, at most `limit`."""
        q = f"*[System[EventRecordID>{record}]]" if record else f"*[System[TimeCreated[timediff(@SystemTime) <= {FIRST_MS}]]]"
        h = self._query(ch, q, newest_first=False)
        if h is None:
            return []
        res = []
        try:
            while len(res) < limit:
                got = self._next(h, min(self.BATCH, limit - len(res)))
                if not got:
                    break
                for xml in got:
                    r = RECORD_RX.search(xml)
                    if r:
                        # no rendered Message over this protocol (that needs the publisher's message files, which
                        # live on the server); the rules read the event's fields, which are all here
                        res.append((int(r.group(1)), "", xml))
        finally:
            self._close(h)
        return res

    def close(self) -> None:
        try:
            self.dce.disconnect()
        except Exception:  # noqa: BLE001
            pass


def method(cfg: dict) -> str:
    return "rpc" if cfg.get("method") == "rpc" else "winrm"


def connect(cfg: dict, pw: str):
    return RpcServer(cfg, pw) if method(cfg) == "rpc" else Server(cfg, pw)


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
    if eid not in (4624, 4627, 4634, 4672, 4688, 4689, 4776):
        return False
    d = {k: html.unescape(v) for k, v in DATA_RX.findall(xml)}
    acct = bare(account)
    if eid == 4624:
        return bare(d.get("TargetUserName", "")) == acct and d.get("LogonType") == "3" and d.get("IpAddress") == me
    if eid in (4634, 4627):
        return bare(d.get("TargetUserName", "")) == acct and d.get("LogonType") == "3"
    if eid == 4776:
        # on a domain controller each pull's NTLM sign-in is also validated there - only a SUCCESS (0x0) is ours;
        # a failed validation of this account is still sent
        return bare(d.get("TargetUserName", "")) == acct and (d.get("Status") or "").lower() in ("0x0", "0")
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


SERVER_IP_FIELD = "pscyberServerIp"    # -> data.win.eventdata.pscyberServerIp in the SOC (1.17.2+)
_EVENTDATA_END = re.compile(r"</EventData>")
_EVENTDATA_EMPTY = re.compile(r"<EventData\s*/>")
_SYSTEM_END = re.compile(r"</System>")


def server_ip(host: str) -> str:
    """The Windows server's address as this collector reaches it (a configured name is resolved once per pull)."""
    try:
        return socket.gethostbyname(host)
    except OSError:
        return host


def with_server_ip(xml: str, ip: str) -> str:
    """Windows records the computer NAME in every event, never its own address - so an agentless server could not be
    found by IP in the SOC (a customer searched 192.168.18.18 and found nothing, 2026-12-17). The collector knows the
    address it read the event from and adds it as ONE extra, clearly-named data item: <Data Name='pscyberServerIp'>.
    Everything Windows wrote is left exactly as it was. An event that carries UserData instead of EventData (e.g.
    1102, the audit log cleared) gets a small EventData of its own right after System."""
    item = f"<Data Name='{SERVER_IP_FIELD}'>{html.escape(ip, quote=True)}</Data>"
    if _EVENTDATA_END.search(xml):
        return _EVENTDATA_END.sub(lambda _m: item + "</EventData>", xml, count=1)
    if _EVENTDATA_EMPTY.search(xml):
        return _EVENTDATA_EMPTY.sub(lambda _m: f"<EventData>{item}</EventData>", xml, count=1)
    if _SYSTEM_END.search(xml):
        return _SYSTEM_END.sub(lambda _m: f"</System><EventData>{item}</EventData>", xml, count=1)
    return xml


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
    me = my_address(cfg["host"], 135 if method(cfg) == "rpc" else int(cfg.get("port") or 5985))
    ip = server_ip(cfg["host"])
    srv = connect(cfg, pw)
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
                    data = message(msg, with_server_ip(xml, ip))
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
        srv = connect(cfg, pw)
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
