#!/usr/bin/env python3
"""PSCyber collector TLS tunnel in Python - the fallback for a box whose stunnel cannot verify the SOC.

Seen on RHEL 9.9: stunnel 5.71 (built for OpenSSL 3.2) running on OpenSSL 3.5.9 finds NOTHING in its trust
store - "unable to get local issuer certificate" with the CA file, "Certificate not found in local
repository" with the gateway certificate itself pinned - while `openssl s_client` on the same box, with
the same CA, client certificate and address check, verifies fine. Python's ssl module is that same
OpenSSL, so this does what stunnel was configured to do, and nothing more:

  * reads the SAME config file the installer wrote for stunnel (stunnel.conf) - one source of truth:
    each [section]'s accept, connect, cert, key, CAfile/CApath, checkIP/checkHost;
  * TLS 1.2+ to the gateway, presenting this collector's client certificate, accepting the gateway only
    if its certificate chains to the SOC's CA AND carries the checkIP/checkHost address - never
    unverified, never a pinned shortcut;
  * logs in stunnel's words ("Certificate accepted", "Rejected by CERT") so Diagnostics and the repair
    check read it unchanged.

Used only when the platform's "Repair the tunnel's certificate check" found stunnel unable to verify:
it switches pscyber-tunnel to this file with a systemd drop-in (pscyber-tunnel.service.d/pscyber-python.conf).
Running the repair again removes the drop-in first and tries stunnel again before coming back here.
Python 3.9+ (RHEL 9), stdlib only.
"""
from __future__ import annotations

import asyncio
import ssl
import sys

ETC = "/etc/pscyber-collector"


def log(msg: str) -> None:
    print(msg, flush=True)


def read_conf(path: str) -> list[dict]:
    """The [sections] of an stunnel config, as dicts. Only the keys this tunnel uses."""
    sections: list[dict] = []
    cur: dict | None = None
    with open(path) as f:
        for raw in f:
            ln = raw.strip()
            if not ln or ln.startswith(";") or ln.startswith("#"):
                continue
            if ln.startswith("[") and ln.endswith("]"):
                cur = {"name": ln[1:-1]}
                sections.append(cur)
            elif cur is not None and "=" in ln:
                k, v = (x.strip() for x in ln.split("=", 1))
                cur[k] = v
    return [s for s in sections if s.get("accept") and s.get("connect")]


def split_hostport(v: str) -> tuple[str, int]:
    host, _, port = v.rpartition(":")
    if not host:
        host = "0.0.0.0"
    return host.strip("[]"), int(port)


def context(sec: dict) -> tuple[ssl.SSLContext, str]:
    """Verifying client context, and the name/address the gateway's certificate must carry."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)          # verify_mode = CERT_REQUIRED, check_hostname = True
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ca = f"{ETC}/ca.pem" if sec.get("CAfile", "").endswith("gateway-pin.pem") else sec.get("CAfile")
    ctx.load_verify_locations(cafile=ca or None, capath=None if ca else sec.get("CApath"))
    ctx.load_cert_chain(sec["cert"], sec["key"])
    expect = sec.get("checkIP") or sec.get("checkHost") or split_hostport(sec["connect"])[0]
    return ctx, expect


async def pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> int:
    n = 0
    try:
        while True:
            data = await reader.read(65536)
            if not data:
                break
            n += len(data)
            writer.write(data)
            await writer.drain()
    except (ConnectionError, OSError, asyncio.IncompleteReadError):
        pass
    finally:
        try:
            writer.close()
        except (ConnectionError, OSError):
            pass
    return n


def handler(sec: dict, ctx: ssl.SSLContext, expect: str):
    host, port = split_hostport(sec["connect"])
    name = sec["name"]

    async def handle(lr: asyncio.StreamReader, lw: asyncio.StreamWriter) -> None:
        peer = lw.get_extra_info("peername")
        log(f"Service [{name}] accepted connection from {peer[0]}:{peer[1]}" if peer else f"Service [{name}] accepted connection")
        try:
            rr, rw = await asyncio.wait_for(
                asyncio.open_connection(host, port, ssl=ctx, server_hostname=expect), timeout=20)
        except ssl.SSLCertVerificationError as e:
            log(f"Rejected by CERT at depth=0: {e.verify_message} (gateway {host}:{port}, expected {expect})")
            lw.close()
            return
        except (OSError, ssl.SSLError, asyncio.TimeoutError) as e:
            log(f"Service [{name}] could not reach {host}:{port}: {e}")
            lw.close()
            return
        cert = rw.get_extra_info("peercert") or {}
        subject = ", ".join(f"{k}={v}" for rdn in cert.get("subject", ()) for k, v in rdn)
        log(f"s_connect: connected {host}:{port}")
        log(f"Certificate accepted at depth=0: {subject} ({rw.get_extra_info('ssl_object').version()})")
        up, down = await asyncio.gather(pipe(lr, rw), pipe(rr, lw))
        log(f"Connection closed: {up} byte(s) sent to TLS, {down} byte(s) sent to socket")

    return handle


async def main(path: str) -> None:
    servers = []
    for sec in read_conf(path):
        ctx, expect = context(sec)
        lhost, lport = split_hostport(sec["accept"])
        srv = await asyncio.start_server(handler(sec, ctx, expect), lhost, lport, reuse_address=True)
        servers.append(srv)
        log(f"Service [{sec['name']}] listening on {lhost}:{lport} -> {sec['connect']} (verify against the SOC CA, expect {expect})")
    if not servers:
        log(f"no tunnel sections in {path}")
        sys.exit(1)
    log("Configuration successful (PSCyber Python tunnel)")
    await asyncio.gather(*(s.serve_forever() for s in servers))


if __name__ == "__main__":
    try:
        asyncio.run(main(sys.argv[1] if len(sys.argv) > 1 else f"{ETC}/stunnel.conf"))
    except KeyboardInterrupt:
        pass
    except (OSError, ssl.SSLError, ValueError, KeyError) as e:
        log(f"could not start: {e}")
        sys.exit(1)
