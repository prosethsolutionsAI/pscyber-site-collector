#!/usr/bin/env python3
"""PSCyber collector log guard (1.13.0): a site's logs are not lost to a full disk, a stopped Wazuh agent
or a link to the SOC that went down. Its own service (pscyber-logguard), a look every few seconds.
Standard library only; Python 3.9 (RHEL 9).

THE DISK. The per-device files here are only this box's relay copy, so the guard keeps room for new
lines by removing OUR OWN already-sent files, oldest first, before the disk fills: a set-aside
.backlog, compressed rotations (.gz), rotated feeds (.json.1), then rotated .log.1 older than an hour,
then the journal shrunk to 200 MB. It never removes a live .log file, nor anything outside
/var/log/pscyber, nor a file a gap below still needs (unless the disk is critically full: new logs
come first). It also holds a RESERVE file, removed the moment the disk runs low - room at once, when
something else on the box fills it faster than this can look. What else is using the disk is reported
to the SOC, never touched.

GAPS. The agent drops events when its queue is full (link down long enough, or more logs than its rate
limit) and reads nothing while it is stopped. The agent's own state file (wazuh-agentd.state, rewritten
every 5 s) says which: from the moment its queue passes 80% (or the link is down, or it stopped
reporting) the guard notes where every log file stood one look EARLIER, and holds the files open, so a
rotation, compression or delete meanwhile cannot take the lines away. Its queue never filled after all:
nothing was lost, the note is dropped. It did: once the agent is connected and calm again for 20 s, the
lines written in between are a gap.

REPLAY. A gap is written back onto the end of the SAME file - so the agent reads those lines again as
the same source, decoded and labelled exactly as the first time - at half the agent's rate limit, and
paused while its queue is more than 30% full, so the replay cannot be the next overflow. Lines keep
their own time stamps. A few lines either side of a gap may arrive twice: twice is better than never.
Gaps older than 7 days are given up (and said so).

Reported to the SOC by the heartbeat (logguard.json): free space, what was freed, any open gap,
what is waiting to be replayed, what has been and what could not be.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time

ETC = "/etc/pscyber-collector"
STATE_DIR = "/var/lib/pscyber-collector"
STATE_FILE = f"{STATE_DIR}/logguard-state.json"
STATUS_FILE = f"{ETC}/logguard.json"
RESERVE = f"{STATE_DIR}/reserve.bin"
LOGDIR = "/var/log/pscyber"
SYSLOG_DIR = f"{LOGDIR}/syslog"
FEEDS_DIR = f"{LOGDIR}/feeds"
TRAPS = f"{LOGDIR}/snmptraps.log"
AGENTD_STATE = "/var/ossec/var/run/wazuh-agentd.state"
PIDDIR = "/var/ossec/var/run"
OSSEC_CONF = "/var/ossec/etc/ossec.conf"

POLL = 2.0                     # seconds between looks
DISK_EVERY = 20.0              # seconds between disk checks
STALE = 15.0                   # agentd rewrites its state every 5 s: older than this, it is not running
ARM, FULL, CALM = 0.80, 0.97, 0.50   # agent queue: note the files / events are being dropped / settled
SETTLE = 20.0                  # connected and calm this long before a gap is closed
REPLAY_PAUSE = 0.30            # the replay waits while the agent's queue is fuller than this
MAX_GAP_AGE = 7 * 86400
MAX_TRACKED = 500              # files held open for one gap
CHUNK = 64 * 1024
ROTATED_LOG_AGE = 3600         # a rotated .log.1 is removed for space only once it is this old
JOURNAL_EVERY = 3600
GIB, MIB = 1024 ** 3, 1024 ** 2
BINARY = getattr(os, "O_BINARY", 0)   # Windows (the tests) would otherwise write \r\n


def log(msg: str) -> None:
    print(msg, flush=True)


def pread(fd: int, n: int, off: int) -> bytes:
    if hasattr(os, "pread"):
        return os.pread(fd, n, off)
    os.lseek(fd, off, os.SEEK_SET)   # (the tests run on Windows, which has no pread; one thread, so this is safe)
    return os.read(fd, n)


def _clamp(v: float, lo: float, hi: float) -> int:
    return int(min(max(v, lo), hi))


def fsinfo() -> tuple[int, int] | None:
    """(size, free for us) of the filesystem the logs are on."""
    try:
        fs = os.statvfs(LOGDIR)
    except (OSError, AttributeError):
        return None
    return fs.f_blocks * fs.f_frsize, fs.f_bavail * fs.f_frsize


def thresholds(total: int) -> dict:
    """Low: start freeing. Critical: new logs come before a gap's held files. Reserve: what is kept back."""
    return {"low": _clamp(total * 0.05, 512 * MIB, 5 * GIB), "critical": _clamp(total * 0.02, 256 * MIB, 2 * GIB),
            "reserve": _clamp(total * 0.02, 128 * MIB, 1 * GIB)}


# ------------------------------------------------------------------ the agent
def _buffer_conf() -> dict:
    try:
        text = open(OSSEC_CONF).read()
    except OSError:
        return {"queue_size": 5000, "events_per_second": 500, "disabled": False}
    block = re.search(r"<client_buffer>(.*?)</client_buffer>", text, re.S)
    body = block.group(1) if block else ""

    def val(tag, default):
        m = re.search(rf"<{tag}>\s*([^<\s]+)\s*</{tag}>", body)
        return m.group(1) if m else default
    try:
        return {"queue_size": max(1, int(val("queue_size", "5000"))), "events_per_second": max(1, int(val("events_per_second", "500"))),
                "disabled": val("disabled", "no") == "yes"}
    except ValueError:
        return {"queue_size": 5000, "events_per_second": 500, "disabled": False}


def reader_running() -> bool | None:
    """Is the agent's log reader (wazuh-logcollector) running? Its pid file goes the moment it stops - seen at once,
    where the state file only goes stale after STALE seconds. None where this cannot be told."""
    if not os.path.isdir(PIDDIR):
        return None
    try:
        pids = [f.rsplit("-", 1)[-1].removesuffix(".pid") for f in os.listdir(PIDDIR) if f.startswith("wazuh-logcollector-")]
    except OSError:
        return None
    return any(p.isdigit() and os.path.exists(f"/proc/{p}") for p in pids)


def health(now: float) -> dict:
    """What the agent says about itself: connected?, how full its queue is, and is it running at all."""
    conf = _buffer_conf()
    out = {"status": "", "fill": 0.0, "stale": True, "eps": conf["events_per_second"], "disabled": conf["disabled"]}
    if reader_running() is False:
        out["stopped"] = True
        return out
    try:
        st = os.stat(AGENTD_STATE)
        vals = {}
        for line in open(AGENTD_STATE):
            if "=" in line and not line.startswith("#"):
                k, v = line.strip().split("=", 1)
                vals[k] = v.strip().strip("'")
    except OSError:
        return out
    out["stale"] = now - st.st_mtime > STALE
    out["status"] = vals.get("status", "")
    if (vals.get("msg_buffer") or "").isdigit():
        out["fill"] = int(vals["msg_buffer"]) / conf["queue_size"]
    return out


def level(h: dict) -> str:
    """ok | arm (could start losing) | loss (losing now)."""
    if h["stale"] or h["fill"] >= FULL or (h["disabled"] and h["status"] != "connected"):
        return "loss"
    if h["fill"] >= ARM or h["status"] != "connected":
        return "arm"
    return "ok"


def calm(h: dict) -> bool:
    return not h["stale"] and h["status"] == "connected" and h["fill"] < CALM


# ------------------------------------------------------------------ the files
def live_files() -> list[str]:
    """The files the agent reads: one per device, the trap log, the cloud feeds."""
    out = []
    for d, suffix in ((SYSLOG_DIR, ".log"), (FEEDS_DIR, ".json")):
        try:
            out += [os.path.join(d, f) for f in os.listdir(d) if f.endswith(suffix)]
        except OSError:
            pass
    if os.path.isfile(TRAPS):
        out.append(TRAPS)
    return sorted(out)


def snapshot() -> dict:
    """path -> {key, size} - key is device:inode, which a rename (rotation) keeps."""
    out = {}
    for p in live_files():
        try:
            st = os.stat(p)
        except OSError:
            continue
        out[p] = {"key": f"{st.st_dev}:{st.st_ino}", "size": st.st_size}
    return out


def find_by_key(key: str) -> str | None:
    """A file we noted, wherever a rotation moved it (same directory, another name)."""
    for d in (SYSLOG_DIR, FEEDS_DIR, LOGDIR):
        try:
            with os.scandir(d) as it:
                for e in it:
                    try:
                        st = e.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    if f"{st.st_dev}:{st.st_ino}" == key and e.is_file(follow_symlinks=False):
                        return e.path
        except OSError:
            pass
    return None


# ------------------------------------------------------------------ the guard
class Guard:
    def __init__(self):
        self.st = self._load()
        self.fds: dict[str, int] = {}
        self.history: list[tuple[float, dict]] = [(time.time(), snapshot())]   # the last STALE + a few seconds of looks
        self.calm_since: float | None = None
        self.last_disk = 0.0
        self.last_journal = 0.0
        self.tokens = 0.0
        self.last_tick = time.time()
        self.health: dict = {}
        self.disk: dict = {}

    # -------------------------------------------------- state
    @staticmethod
    def _load() -> dict:
        try:
            st = json.load(open(STATE_FILE))
            if isinstance(st, dict):
                st.setdefault("open", None)
                st.setdefault("pending", [])
                st.setdefault("totals", {})
                st.setdefault("freed", [])
                return st
        except (OSError, ValueError):
            pass
        return {"open": None, "pending": [], "totals": {}, "freed": []}

    def save(self) -> None:
        try:
            os.makedirs(STATE_DIR, exist_ok=True)
            tmp = STATE_FILE + ".new"
            with open(tmp, "w") as f:
                json.dump(self.st, f)
            os.replace(tmp, STATE_FILE)
        except OSError:
            pass   # a full disk: kept in memory, written at the next look that has room

    def _add(self, what: str, n: int) -> None:
        t = self.st["totals"]
        t[what] = int(t.get(what, 0)) + int(n)

    # -------------------------------------------------- held files
    def _hold(self, key: str, path: str) -> int | None:
        if key in self.fds:
            return self.fds[key]
        if len(self.fds) >= MAX_TRACKED:
            return None
        p = path if os.path.exists(path) and self._key(path) == key else find_by_key(key)
        if not p:
            return None
        try:
            fd = os.open(p, os.O_RDONLY | BINARY)
        except OSError:
            return None
        if self._fdkey(fd) != key:
            os.close(fd)
            return None
        self.fds[key] = fd
        return fd

    @staticmethod
    def _key(path: str) -> str | None:
        try:
            st = os.stat(path)
            return f"{st.st_dev}:{st.st_ino}"
        except OSError:
            return None

    @staticmethod
    def _fdkey(fd: int) -> str:
        st = os.fstat(fd)
        return f"{st.st_dev}:{st.st_ino}"

    def _release(self, key: str) -> None:
        fd = self.fds.pop(key, None)
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass

    def _needed(self) -> set:
        keys = {s["key"] for s in self.st["pending"]}
        if self.st["open"]:
            keys |= set(self.st["open"]["files"])
        return keys

    # -------------------------------------------------- one look
    def step(self, now: float) -> None:
        h = health(now)
        self.health = h
        lv = level(h)
        snap = snapshot()
        g = self.st["open"]
        if lv != "ok":
            self.calm_since = None
            if g is None:
                g = self.st["open"] = {"since": now, "confirmed": False, "files": {}}
                # where every file stood one look EARLIER: lines read just before are not counted as sent. An agent
                # noticed only by its state file going stale stopped up to STALE seconds ago: from where things stood then.
                back = POLL if h.get("stopped") or not h["stale"] else STALE + 2 * POLL
                base = next((s for t, s in reversed(self.history) if t <= now - back), self.history[0][1])
                for p, s in base.items():
                    g["files"][s["key"]] = {"path": p, "start": s["size"]}
                why = "stopped" if h.get("stopped") else "not reporting" if h["stale"] else h["status"] or "?"
                log(f"agent {why}, queue {h['fill']:.0%} - noting where every log file stands")
            for p, s in snap.items():
                if s["key"] not in g["files"]:     # a file that appeared meanwhile (new device, or rotated in): all of it
                    g["files"][s["key"]] = {"path": p, "start": 0}
            for k, f in g["files"].items():
                if k not in self.fds and not f.get("unheld") and self._hold(k, f["path"]) is None:
                    f["unheld"] = True            # gone already (or too many files): not looked for every look
            if lv == "loss" and not g["confirmed"]:
                g["confirmed"] = True
                log("events are being dropped - the lines from now on will be sent again")
            self.save()
        elif g is not None:
            if calm(h):
                self.calm_since = self.calm_since or now
                if now - self.calm_since >= SETTLE:
                    self._close(now)
            else:
                self.calm_since = None
        self.history = [(t, s) for t, s in self.history if t >= now - (STALE + 4 * POLL)] + [(now, snap)]
        if now - self.last_disk >= DISK_EVERY:
            self.last_disk = now
            self.disk_step(now)
            self.write_status(now)
        if self.st["pending"] and lv == "ok" and h["fill"] < REPLAY_PAUSE:
            self.replay(now, h)

    def _close(self, now: float) -> None:
        g, self.st["open"] = self.st["open"], None
        self.calm_since = None
        if not g["confirmed"]:
            for k in g["files"]:
                if k not in {s["key"] for s in self.st["pending"]}:
                    self._release(k)
            log("the agent's queue settled before anything was dropped - nothing to send again")
            self.save()
            return
        segs, lost = 0, 0
        for k, f in g["files"].items():
            fd = self.fds.get(k)
            if fd is None:
                fd = self._hold(k, f["path"])
            if fd is None:
                continue                      # gone before it could be held: counted below as lost if it had grown
            end = os.fstat(fd).st_size
            end = self._line_end(fd, end)
            start = int(f["start"])
            if end <= start:
                if k not in {s["key"] for s in self.st["pending"]}:
                    self._release(k)
                continue
            self.st["pending"].append({"key": k, "path": f["path"], "start": start, "end": end, "pos": start,
                                       "since": g["since"], "aligned": start == 0})
            segs += 1
        self._add("gaps", 1)
        log(f"gap closed ({int(now - g['since'])} s) - {segs} file(s) to send again")
        self.save()

    @staticmethod
    def _line_end(fd: int, end: int) -> int:
        """Up to the end of the line in progress at `end`, so a line is never cut in two."""
        if end == 0:
            return 0
        try:
            if pread(fd, 1, end - 1) == b"\n":
                return end
            more = pread(fd, CHUNK, end)
        except OSError:
            return end
        i = more.find(b"\n")
        return end + i + 1 if i >= 0 else end

    # -------------------------------------------------- replay
    def replay(self, now: float, h: dict, budget: float = 1.0) -> None:
        rate = max(20.0, h["eps"] * 0.5)          # lines a second
        self.tokens = min(rate, self.tokens + (now - self.last_tick) * rate)
        self.last_tick = now
        t0 = time.time()
        while self.st["pending"] and self.tokens >= 1 and time.time() - t0 < budget:
            seg = self.st["pending"][0]
            if now - float(seg.get("since", now)) > MAX_GAP_AGE:
                self._drop(seg, "older than 7 days")
                continue
            fd = self.fds.get(seg["key"])
            if fd is None:
                fd = self._hold(seg["key"], seg["path"])
            if fd is None:
                self._drop(seg, "the file was removed before it could be sent again")
                continue
            if not seg.get("aligned"):
                seg["pos"] = self._line_start(fd, int(seg["pos"]))
                seg["aligned"] = True
            pos, end = int(seg["pos"]), int(seg["end"])
            if pos >= end:
                self._finish(seg)
                continue
            data = pread(fd, min(CHUNK, end - pos), pos)
            if not data:
                self._drop(seg, "the file is shorter than noted")
                continue
            if pos + len(data) < end:
                cut = data.rfind(b"\n")
                if cut >= 0:
                    data = data[:cut + 1]
            lines = data.count(b"\n") or 1
            if lines > self.tokens:              # within the rate: whole lines only
                keep, n = 0, 0
                for i, b in enumerate(data):
                    if b == 10:
                        n += 1
                        keep = i + 1
                        if n >= int(self.tokens):
                            break
                if not keep:
                    break
                data, lines = data[:keep], n
            if not self._append(seg["path"], fd, data):
                break                              # the disk is full: try again at the next look
            seg["pos"] = pos + len(data)
            self.tokens -= lines
            self._add("replayed_lines", lines)
            self._add("replayed_bytes", len(data))
            if seg["pos"] >= end:
                self._finish(seg)
        self.save()

    @staticmethod
    def _line_start(fd: int, pos: int) -> int:
        """A gap that starts inside a line skips that line: it was being written as the agent read it."""
        if pos == 0:
            return 0
        if pread(fd, 1, pos - 1) == b"\n":
            return pos
        more = pread(fd, CHUNK, pos)
        i = more.find(b"\n")
        return pos + i + 1 if i >= 0 else pos

    @staticmethod
    def _append(path: str, src_fd: int, data: bytes) -> bool:
        created = not os.path.exists(path)
        try:
            wfd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | BINARY, 0o640)
        except OSError:
            return False
        try:
            if created:
                st = os.fstat(src_fd)
                try:
                    os.fchown(wfd, st.st_uid, st.st_gid)
                except (OSError, AttributeError):
                    pass
            os.write(wfd, data)
            return True
        except OSError:
            return False
        finally:
            os.close(wfd)

    def _finish(self, seg: dict) -> None:
        self.st["pending"].remove(seg)
        if seg["key"] not in self._needed():
            self._release(seg["key"])
        log(f"sent again: {seg['path']} ({int(seg['end']) - int(seg['start'])} bytes)")

    def _drop(self, seg: dict, why: str) -> None:
        self.st["pending"].remove(seg)
        self._add("lost_bytes", max(0, int(seg["end"]) - int(seg["pos"])))
        self.st["totals"]["lost_why"] = why
        if seg["key"] not in self._needed():
            self._release(seg["key"])
        log(f"could not send again {seg['path']}: {why}")

    # -------------------------------------------------- disk
    def disk_step(self, now: float) -> None:
        info = fsinfo()
        if info is None:
            return
        total, free = info
        th = thresholds(total)
        reserve = os.path.exists(RESERVE)
        if free < th["low"]:
            free = self.make_room(now, total, free, th)
        elif not reserve and free > 2 * th["low"] + th["reserve"]:
            self._make_reserve(th["reserve"])
        self.disk = {"total_bytes": total, "free_bytes": free, "low_bytes": th["low"],
                     "reserve": os.path.exists(RESERVE), "ours_bytes": self._ours()}

    def make_room(self, now: float, total: int, free: int, th: dict) -> int:
        want = int(th["low"] * 1.5)
        if os.path.exists(RESERVE):
            free += self._remove(RESERVE, "the reserve kept for exactly this", now)
            if free >= want:
                return free
        needed = self._needed()
        for path in self._candidates(now):
            if free >= want:
                return free
            if self._key(path) in needed:
                continue
            free += self._remove(path, "already sent to the SOC", now)
        if free < want and now - self.last_journal >= JOURNAL_EVERY:
            self.last_journal = now
            before = free
            try:
                subprocess.run(["journalctl", "--vacuum-size=200M"], capture_output=True, timeout=120)
            except (OSError, subprocess.SubprocessError):
                pass
            free = self._free()
            if free > before:
                self._note(now, "system journal shrunk to 200 MB", free - before)
        if free < th["critical"]:
            # New logs come first: let go of files held only for a gap (rotated away or deleted already).
            for key in list(self.fds):
                if free >= th["critical"]:
                    break
                fd = self.fds[key]
                try:
                    st = os.fstat(fd)
                except OSError:
                    continue
                if st.st_nlink == 0:
                    for seg in [s for s in self.st["pending"] if s["key"] == key]:
                        self._drop(seg, "let go to keep room for new logs (the disk was full)")
                    if self.st["open"] and key in self.st["open"]["files"]:
                        self.st["open"]["files"].pop(key, None)
                        self._add("lost_bytes", st.st_size)
                        self.st["totals"]["lost_why"] = "let go to keep room for new logs (the disk was full)"
                    self._release(key)
                    free = self._free()
                    self._note(now, "a log held for a gap, let go: the disk was full", st.st_size)
        return free

    def _candidates(self, now: float) -> list[str]:
        """Our own already-sent files, the least useful first: set-aside backlogs, compressed rotations,
        rotated feeds, then rotated logs over an hour old. Never a live .log / .json."""
        tiers: list[list] = [[], [], [], []]
        for d in (SYSLOG_DIR, LOGDIR, FEEDS_DIR):
            try:
                names = os.listdir(d)
            except OSError:
                continue
            for f in names:
                p = os.path.join(d, f)
                if not os.path.isfile(p):
                    continue
                try:
                    mt = os.path.getmtime(p)
                except OSError:
                    continue
                if d == SYSLOG_DIR and f.endswith(".backlog"):
                    tiers[0].append((mt, p))
                elif re.search(r"\.(log|json)(\.\d+)?\.gz$", f):
                    tiers[1].append((mt, p))
                elif d == FEEDS_DIR and re.search(r"\.json\.\d+$", f):
                    tiers[2].append((mt, p))
                elif d != FEEDS_DIR and re.search(r"\.log\.\d+$", f) and now - mt > ROTATED_LOG_AGE:
                    tiers[3].append((mt, p))
        return [p for t in tiers for _, p in sorted(t)]

    def _remove(self, path: str, why: str, now: float) -> int:
        try:
            size = os.path.getsize(path)
            os.remove(path)
        except OSError:
            return 0
        self._note(now, f"{os.path.basename(path)} removed - {why}", size)
        return size

    def _note(self, now: float, what: str, n: int) -> None:
        self._add("freed_bytes", n)
        self.st["freed"] = (self.st["freed"] + [{"at": int(now), "what": what[:200], "bytes": int(n)}])[-10:]
        log(f"disk: {what} ({n // MIB} MB)")

    @staticmethod
    def _free() -> int:
        info = fsinfo()
        return info[1] if info else 0

    @staticmethod
    def _make_reserve(size: int) -> None:
        try:
            os.makedirs(STATE_DIR, exist_ok=True)
            fd = os.open(RESERVE + ".new", os.O_WRONLY | os.O_CREAT | os.O_TRUNC | BINARY, 0o600)
            try:
                if hasattr(os, "posix_fallocate"):
                    os.posix_fallocate(fd, 0, size)   # really allocated - a sparse file would keep nothing back
                else:
                    block = b"\0" * MIB
                    for _ in range(size // MIB):
                        os.write(fd, block)
            finally:
                os.close(fd)
            os.replace(RESERVE + ".new", RESERVE)
        except OSError:
            try:
                os.remove(RESERVE + ".new")
            except OSError:
                pass

    @staticmethod
    def _ours() -> int:
        n = 0
        for d in (SYSLOG_DIR, FEEDS_DIR, LOGDIR):
            try:
                with os.scandir(d) as it:
                    for e in it:
                        if e.is_file(follow_symlinks=False):
                            n += e.stat(follow_symlinks=False).st_size
            except OSError:
                pass
        return n

    # -------------------------------------------------- report
    def write_status(self, now: float) -> None:
        g = self.st["open"]
        pend = self.st["pending"]
        h = self.health
        out = {
            "at": int(now),
            "agent": {"level": level(h) if h else "", "status": h.get("status", ""), "queue_pct": round(100 * h.get("fill", 0), 1),
                      "running": not h.get("stale", True)},
            "disk": self.disk,
            "gap": {"since": int(g["since"]), "dropping": bool(g["confirmed"]), "files": len(g["files"])} if g else None,
            "pending": {"files": len(pend), "bytes": sum(int(s["end"]) - int(s["pos"]) for s in pend),
                        "oldest": int(min(float(s["since"]) for s in pend)) if pend else None},
            "totals": self.st["totals"],
            "freed": self.st["freed"],
        }
        try:
            tmp = STATUS_FILE + ".new"
            with open(tmp, "w") as f:
                json.dump(out, f)
            os.replace(tmp, STATUS_FILE)
        except OSError:
            pass


def main() -> int:
    if len(sys.argv) > 1 and sys.argv[1] == "status":
        try:
            print(json.dumps(json.load(open(STATUS_FILE)), indent=1))
        except (OSError, ValueError):
            print("no report yet")
        return 0
    os.makedirs(STATE_DIR, exist_ok=True)
    g = Guard()
    log(f"log guard started - {len(g.st['pending'])} gap file(s) waiting to be sent again")
    while True:
        try:
            g.step(time.time())
        except Exception as e:  # noqa: BLE001 - one bad look never stops the guard
            log(f"look failed: {type(e).__name__}: {e}")
        time.sleep(POLL)


if __name__ == "__main__":
    sys.exit(main())
