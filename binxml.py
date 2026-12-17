#!/usr/bin/env python3
"""PSCyber Site Collector - Windows binary XML (BinXml) -> the event XML wevtutil prints (collector 1.17.0+).

The read-only way of pulling Windows logs (winlogs.py, method "rpc") asks the server's Event Log service over RPC
(MS-EVEN6 - the protocol Event Viewer uses to open another computer's log) with an account that is ONLY in
"Event Log Readers". That service hands back each event in its binary form: a template (the XML shape, with numbered
holes) plus the values for the holes. This turns it into the same XML `wevtutil qe /f:xml` prints, so the manager's
windows_eventchannel decoder and every stock Windows rule read it exactly as they read an agent's events.

Standard library only. Written from the MS-EVEN6 specification (2.2.17 result set, BinXml grammar) and checked against
real records from a Windows Server 2022 DC (Security, System, Sysmon, PowerShell). A record it cannot read raises
BinXmlError - the caller counts it and moves on; one bad record never stops a pull.
"""
from __future__ import annotations

import struct
from datetime import datetime, timedelta, timezone

EOF, OPEN, CLOSE_START, CLOSE_EMPTY, END, VALUE, ATTR, CDATA, CHARREF, ENTREF, PITARGET, PIDATA, TEMPLATE, \
    NORMAL_SUB, OPTIONAL_SUB, FRAGMENT = range(16)
MORE = 0x40                         # the "has attributes" / "more attributes" bit on a token
EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)
MAX_DEPTH = 32                      # nested BinXml values (UserData) - deeper is not a real event


class BinXmlError(ValueError):
    pass


def _esc(s: str, attr: bool = False) -> str:
    s = s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return s.replace("'", "&apos;") if attr else s


class _Sub:
    __slots__ = ("index", "optional")

    def __init__(self, index: int, optional: bool):
        self.index, self.optional = index, optional


class _Elem:
    __slots__ = ("name", "attrs", "children")

    def __init__(self, name: str):
        self.name, self.attrs, self.children = name, [], []


class _Raw:
    """Already-rendered XML (an entity / char reference, or a whole nested template instance)."""
    __slots__ = ("xml",)

    def __init__(self, xml: str):
        self.xml = xml


class _Reader:
    def __init__(self, b: bytes, pos: int = 0, end: int | None = None, depth: int = 0):
        self.b, self.p, self.end, self.depth = b, pos, len(b) if end is None else end, depth
        if depth > MAX_DEPTH:
            raise BinXmlError("binary XML nested too deep")

    def take(self, n: int) -> bytes:
        if n < 0 or self.p + n > self.end:
            raise BinXmlError(f"record ends early at byte {self.p} (wanted {n} more)")
        v = self.b[self.p:self.p + n]
        self.p += n
        return v

    def u8(self) -> int:
        return self.take(1)[0]

    def u16(self) -> int:
        return struct.unpack("<H", self.take(2))[0]

    def u32(self) -> int:
        return struct.unpack("<I", self.take(4))[0]

    def peek(self) -> int:
        if self.p >= self.end:
            raise BinXmlError("record ends early")
        return self.b[self.p]

    def name(self) -> str:
        self.u16()                                   # hash
        n = self.u16()
        s = self.take(2 * n).decode("utf-16-le", "replace")
        self.u16()                                   # terminating null
        return s

    def ustr(self) -> str:
        n = self.u16()
        return self.take(2 * n).decode("utf-16-le", "replace")

    # ---------------------------------------------------------------- the grammar
    def fragment(self, in_template: bool) -> list:
        """Nodes until EOF (or the end of this buffer)."""
        out = []
        while self.p < self.end:
            t = self.peek()
            if t == EOF:
                self.p += 1
                break
            if t == FRAGMENT:
                self.take(4)                         # token, major, minor, flags
            elif t == TEMPLATE:
                out.append(self.template())
            elif t & ~MORE == OPEN:
                out.append(self.element(in_template))
            else:
                out.extend(self.content(in_template, stop_at_end=False))
                if self.p < self.end and self.peek() not in (EOF, FRAGMENT, TEMPLATE, OPEN, OPEN | MORE):
                    raise BinXmlError(f"unexpected token 0x{self.peek():02x} at byte {self.p}")
        return out

    def element(self, in_template: bool) -> _Elem:
        tok = self.u8()
        if in_template:
            self.u16()                               # dependency id
        self.u32()                                   # element byte length
        e = _Elem(self.name())
        if tok & MORE:
            self.u32()                               # attribute list byte length
            while True:
                at = self.u8()
                if at & ~MORE != ATTR:
                    raise BinXmlError(f"expected an attribute at byte {self.p - 1}, got 0x{at:02x}")
                e.attrs.append((self.name(), self.values(in_template)))
                if not at & MORE:
                    break
        t = self.u8()
        if t == CLOSE_EMPTY:
            return e
        if t != CLOSE_START:
            raise BinXmlError(f"expected the end of <{e.name}>'s start tag at byte {self.p - 1}, got 0x{t:02x}")
        e.children = self.content(in_template, stop_at_end=True)
        return e

    def values(self, in_template: bool) -> list:
        """An attribute's value: one or more value / substitution / reference tokens."""
        out = []
        while self.p < self.end and self.peek() & ~MORE in (VALUE, NORMAL_SUB, OPTIONAL_SUB, CHARREF, ENTREF):
            out.extend(self.content(in_template, stop_at_end=False, one=True))
        return out

    def content(self, in_template: bool, stop_at_end: bool, one: bool = False) -> list:
        out = []
        while self.p < self.end:
            t = self.peek()
            base = t & ~MORE
            if base == END and stop_at_end:
                self.p += 1
                return out
            if base == OPEN:
                out.append(self.element(in_template))
            elif base == VALUE:
                self.p += 1
                vt = self.u8()
                if vt != 0x01:
                    raise BinXmlError(f"text value of type 0x{vt:02x} at byte {self.p}")
                out.append(self.ustr())
            elif t in (NORMAL_SUB, OPTIONAL_SUB):
                self.p += 1
                idx = self.u16()
                self.u8()                            # value type (the instance data carries it again)
                out.append(_Sub(idx, t == OPTIONAL_SUB))
            elif base == CDATA:
                self.p += 1
                out.append(_Raw("<![CDATA[" + self.ustr() + "]]>"))
            elif base == CHARREF:
                self.p += 1
                out.append(_Raw(f"&#{self.u16()};"))
            elif base == ENTREF:
                self.p += 1
                out.append(_Raw(f"&{self.name()};"))
            elif base == PITARGET:
                self.p += 1
                target = self.name()
                data = ""
                if self.p < self.end and self.peek() == PIDATA:
                    self.p += 1
                    data = " " + self.ustr()
                out.append(_Raw(f"<?{target}{data}?>"))
            elif t == TEMPLATE:
                out.append(self.template())
            elif not stop_at_end and t in (EOF, FRAGMENT):
                return out
            else:
                raise BinXmlError(f"unexpected token 0x{t:02x} at byte {self.p}")
            if one:
                return out
        if stop_at_end:
            raise BinXmlError("element not closed before the record ended")
        return out

    def template(self) -> _Raw:
        """A template instance: the definition (inline in RPC results), then its values - rendered right here."""
        self.u8()                                    # the token
        self.u8()                                    # 0x00 / 0x01
        self.take(16)                                # template GUID
        length = self.u32()
        start = self.p
        body = _Reader(self.b, start, start + length, self.depth).fragment(in_template=True)
        self.p = start + length
        count = self.u32()
        if count > 4096:
            raise BinXmlError(f"implausible {count} template values")
        desc = [(self.u16(), self.u8(), self.u8())[:2] for _ in range(count)]
        vals = []
        for size, vt in desc:
            vals.append((vt, self.take(size)))
        return _Raw("".join(_render(n, vals, self.depth) for n in body))


# -------------------------------------------------------------------- substitution values -> text
def _filetime(v: int) -> str:
    dt = EPOCH + timedelta(microseconds=v // 10)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{v % 10_000_000:07d}Z"


def _sid(b: bytes) -> str:
    if len(b) < 8:
        raise BinXmlError("SID too short")
    rev, n = b[0], b[1]
    auth = int.from_bytes(b[2:8], "big")
    subs = struct.unpack_from("<" + "I" * n, b, 8)
    return f"S-{rev}-{auth}" + "".join(f"-{s}" for s in subs)


def _guid(b: bytes) -> str:
    a, c, d = struct.unpack_from("<IHH", b, 0)
    return "{%08x-%04x-%04x-%s-%s}" % (a, c, d, b[8:10].hex(), b[10:16].hex())     # as Windows prints them


_FIXED = {0x03: ("<b", 1), 0x04: ("<B", 1), 0x05: ("<h", 2), 0x06: ("<H", 2), 0x07: ("<i", 4), 0x08: ("<I", 4),
          0x09: ("<q", 8), 0x0A: ("<Q", 8), 0x0B: ("<f", 4), 0x0C: ("<d", 8)}


def _one(vt: int, b: bytes, depth: int) -> tuple[str, bool]:
    """(text, is_xml). is_xml = already XML (a nested BinXml value), not to be escaped."""
    if vt == 0x00:
        return "", False
    if vt == 0x01:
        return b.decode("utf-16-le", "replace").rstrip("\x00"), False
    if vt == 0x02:
        return b.decode("latin-1").rstrip("\x00"), False
    if vt in _FIXED:
        fmt, _ = _FIXED[vt]
        v = struct.unpack(fmt, b[:struct.calcsize(fmt)])[0]
        return (repr(v) if isinstance(v, float) else str(v)), False
    if vt == 0x0D:
        return ("true" if struct.unpack("<I", b[:4])[0] else "false"), False
    if vt == 0x0E:
        return b.hex().upper(), False
    if vt == 0x0F:
        return _guid(b), False
    if vt == 0x10:
        return "0x%x" % int.from_bytes(b, "little"), False
    if vt == 0x11:
        return _filetime(struct.unpack("<Q", b[:8])[0]), False
    if vt == 0x12:
        y, mo, _, d, h, mi, s, ms = struct.unpack("<8H", b[:16])
        return f"{y:04d}-{mo:02d}-{d:02d}T{h:02d}:{mi:02d}:{s:02d}.{ms:03d}0000Z", False
    if vt == 0x13:
        return _sid(b), False
    if vt == 0x14:
        return "0x%x" % struct.unpack("<I", b[:4])[0], False
    if vt == 0x15:
        return "0x%x" % struct.unpack("<Q", b[:8])[0], False
    if vt == 0x21:
        return "".join(_render(n, [], depth + 1) for n in _Reader(b, 0, None, depth + 1).fragment(in_template=False)), True
    if vt & 0x80:                                    # an array
        base = vt & 0x7F
        if base == 0x01:
            items = [x for x in b.decode("utf-16-le", "replace").split("\x00")]
            if items and items[-1] == "":
                items.pop()
        else:
            size = _FIXED.get(base, (None, {0x0F: 16, 0x11: 8, 0x12: 16, 0x14: 4, 0x15: 8, 0x0D: 4}.get(base, 0)))[1]
            if not size:
                return b.hex().upper(), False
            items = [_one(base, b[i:i + size], depth)[0] for i in range(0, len(b) - size + 1, size)]
        return ", ".join(items), False
    return b.hex().upper(), False


def _render(node, vals: list, depth: int) -> str:
    if isinstance(node, str):
        return _esc(node)
    if isinstance(node, _Raw):
        return node.xml
    if isinstance(node, _Sub):
        if node.index >= len(vals):
            return ""
        vt, b = vals[node.index]
        text, is_xml = _one(vt, b, depth)
        return text if is_xml else _esc(text)
    attrs = []
    for name, parts in node.attrs:
        if any(isinstance(p, _Sub) and p.optional and (p.index >= len(vals) or vals[p.index][0] == 0x00) for p in parts):
            continue                                 # an optional value that is absent: Windows leaves the attribute out
        text = []
        for p in parts:
            if isinstance(p, str):
                text.append(_esc(p, attr=True))
            elif isinstance(p, _Sub):
                if p.index < len(vals):
                    t, _ = _one(vals[p.index][0], vals[p.index][1], depth)
                    text.append(_esc(t, attr=True))
            else:
                text.append(p.xml)
        attrs.append(f" {name}='{''.join(text)}'")
    inner = "".join(_render(c, vals, depth) for c in node.children)
    if not inner:
        return f"<{node.name}{''.join(attrs)}/>"
    return f"<{node.name}{''.join(attrs)}>{inner}</{node.name}>"


def to_xml(binxml: bytes) -> str:
    """One event's BinXml -> its XML."""
    return "".join(_render(n, [], 0) for n in _Reader(binxml).fragment(in_template=False))


def record_xml(record: bytes) -> str:
    """One record of an EvtRpcQueryNext result (MS-EVEN6 2.2.17: totalSize, headerSize, eventOffset,
    bookmarkOffset, then binXmlSize and the BinXml at eventOffset) -> its XML."""
    if len(record) < 20:
        raise BinXmlError("result record too short")
    try:
        _total, _hdr, ev_off, _bm = struct.unpack_from("<IIII", record, 0)
        size = struct.unpack_from("<I", record, ev_off)[0]
        if ev_off < 16 or ev_off + 4 + size > len(record):
            raise BinXmlError("result record shorter than its BinXml")
        xml = to_xml(record[ev_off + 4: ev_off + 4 + size])
    except (struct.error, IndexError, ValueError) as e:
        raise e if isinstance(e, BinXmlError) else BinXmlError(f"unreadable record: {e}") from None
    if not xml.startswith("<Event"):
        raise BinXmlError("the record holds no event")
    return xml
