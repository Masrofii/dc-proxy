#!/usr/bin/env python3
"""DC proxy bridge: run this on your PC. It opens a local proxy on
127.0.0.1:18080 (SOCKS5 and HTTP CONNECT, with username/password auth)
and tunnels every connection over WSS to the DC proxy gateway on Render.

    python bridge.py [--gateway dc-proxy-il9r.onrender.com] [--port 18080]

Then use this proxy line in your tools:
    127.0.0.1:18080 with username/password per the docs, e.g.
    user commandor-nl-s-1234  -> sticky Surfshark Netherlands session

Optional: --via http://user:pass@host:port routes the WSS connection
through another HTTP proxy first (rarely needed).
Only the Python standard library is used. No dependencies.
"""
import argparse, base64, hashlib, os, select, socket, ssl, struct, sys, threading
from urllib.parse import quote

GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

def ws_connect(gateway, to, user, pw, via):
    host, _, port = gateway.partition(":")
    port = int(port or 443)
    if via:
        from urllib.parse import urlparse
        u = urlparse(via)
        s = socket.create_connection((u.hostname, u.port), timeout=30)
        cred = ""
        if u.username:
            cred = "Proxy-Authorization: Basic " + base64.b64encode(
                f"{u.username}:{u.password or ''}".encode()).decode() + "\r\n"
        s.sendall(f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n{cred}\r\n".encode())
        buf = b""
        while b"\r\n\r\n" not in buf:
            buf += s.recv(4096)
        if b" 200" not in buf.split(b"\r\n")[0]:
            raise OSError("via proxy refused: " + buf.split(b"\r\n")[0].decode(errors="replace"))
    else:
        s = socket.create_connection((host, port), timeout=30)
    ctx = ssl.create_default_context()
    tls = ctx.wrap_socket(s, server_hostname=host)
    key = base64.b64encode(os.urandom(16)).decode()
    auth = base64.b64encode(f"{user}:{pw}".encode()).decode()
    path = f"/tunnel?to={quote(to)}"
    tls.sendall((f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                 f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n"
                 f"Authorization: Basic {auth}\r\n\r\n").encode())
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = tls.recv(4096)
        if not chunk:
            raise OSError("gateway closed during handshake")
        buf += chunk
    status = buf.split(b"\r\n")[0].decode(errors="replace")
    if " 101" not in status:
        raise OSError("gateway refused tunnel: " + status)
    return tls

def ws_send(sock, payload, lock):
    n = len(payload)
    mask = os.urandom(4)
    if n < 126: head = bytes([0x82, 0x80 | n])
    elif n < 65536: head = bytes([0x82, 0x80 | 126]) + n.to_bytes(2, "big")
    else: head = bytes([0x82, 0x80 | 127]) + n.to_bytes(8, "big")
    masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
    with lock:
        sock.sendall(head + mask + masked)

def relay_ws(client, tls):
    lock = threading.Lock()
    stop = threading.Event()
    def c2g():
        try:
            while not stop.is_set():
                data = client.recv(65536)
                if not data: break
                ws_send(tls, data, lock)
        except Exception: pass
        stop.set()
    threading.Thread(target=c2g, daemon=True).start()
    buf = bytearray()
    try:
        while not stop.is_set():
            while len(buf) < 2:
                chunk = tls.recv(65536)
                if not chunk: return
                buf += chunk
            b0, b1 = buf[0], buf[1]
            opcode = b0 & 0x0F
            ln = b1 & 0x7F
            idx = 2
            if ln == 126:
                while len(buf) < 4: buf += tls.recv(65536)
                ln = int.from_bytes(buf[2:4], "big"); idx = 4
            elif ln == 127:
                while len(buf) < 10: buf += tls.recv(65536)
                ln = int.from_bytes(buf[2:10], "big"); idx = 10
            while len(buf) < idx + ln:
                chunk = tls.recv(65536)
                if not chunk: return
                buf += chunk
            payload = bytes(buf[idx:idx + ln]); del buf[:idx + ln]
            if opcode == 8: return
            if opcode == 9:
                ws_send(tls, payload, lock); continue
            if payload:
                client.sendall(payload)
    except Exception:
        pass

def read_exact(s, n):
    data = b""
    while len(data) < n:
        chunk = s.recv(n - len(data))
        if not chunk: raise OSError("eof")
        data += chunk
    return data

def handle_socks(client, gateway, via):
    head = read_exact(client, 2)
    nmethods = head[1]
    methods = read_exact(client, nmethods)
    user = pw = ""
    if 2 in methods:
        client.sendall(b"\x05\x02")
        ver = read_exact(client, 1)
        ulen = read_exact(client, 1)[0]
        user = read_exact(client, ulen).decode()
        plen = read_exact(client, 1)[0]
        pw = read_exact(client, plen).decode()
        client.sendall(b"\x01\x00")
    else:
        client.sendall(b"\x05\x00")
    req = read_exact(client, 4)
    atyp = req[3]
    if atyp == 1:
        host = socket.inet_ntoa(read_exact(client, 4))
    elif atyp == 3:
        host = read_exact(client, read_exact(client, 1)[0]).decode()
    else:
        host = socket.inet_ntop(socket.AF_INET6, read_exact(client, 16))
    port = struct.unpack(">H", read_exact(client, 2))[0]
    try:
        tls = ws_connect(gateway, f"{host}:{port}", user, pw, via)
    except Exception:
        client.sendall(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
        client.close(); return
    client.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
    relay_ws(client, tls)
    try: client.close()
    except Exception: pass

def handle_http(client, gateway, via, first):
    buf = first
    while b"\r\n\r\n" not in buf:
        chunk = client.recv(4096)
        if not chunk:
            client.close(); return
        buf += chunk
    head, _, rest = buf.partition(b"\r\n\r\n")
    lines = head.decode("latin1").split("\r\n")
    parts = lines[0].split(" ")
    method, target = parts[0].upper(), parts[1]
    user = pw = ""
    for l in lines[1:]:
        if l.lower().startswith("proxy-authorization: basic "):
            user, _, pw = base64.b64decode(l.split(" ", 2)[2]).decode().partition(":")
    if method == "CONNECT":
        to = target
    else:
        from urllib.parse import urlparse
        u = urlparse(target)
        to = f"{u.hostname}:{u.port or (443 if u.scheme == 'https' else 80)}"
    try:
        tls = ws_connect(gateway, to, user, pw, via)
    except Exception:
        client.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
        client.close(); return
    if method == "CONNECT":
        client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
    else:
        from urllib.parse import urlparse
        u = urlparse(target)
        path = u.path or "/"
        if u.query: path += "?" + u.query
        new_head = f"{method} {path} HTTP/1.1\r\n" + "\r\n".join(
            l for l in lines[1:] if not l.lower().startswith(("proxy-authorization", "proxy-connection"))) + "\r\n\r\n"
        ws_send(tls, new_head.encode("latin1") + rest, threading.Lock())
    relay_ws(client, tls)
    try: client.close()
    except Exception: pass

def handle(client, gateway, via):
    try:
        client.settimeout(30)
        first = client.recv(1, socket.MSG_PEEK)
        if first == b"\x05":
            handle_socks(client, gateway, via)
        else:
            first = client.recv(4096)
            handle_http(client, gateway, via, first)
    except Exception:
        try: client.close()
        except Exception: pass

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--gateway", default="dc-proxy-il9r.onrender.com")
    ap.add_argument("--port", type=int, default=18080)
    ap.add_argument("--via", default="")
    args = ap.parse_args()
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", args.port))
    srv.listen(128)
    print(f"DC proxy bridge on 127.0.0.1:{args.port} -> wss://{args.gateway}", flush=True)
    while True:
        c, _ = srv.accept()
        threading.Thread(target=handle, args=(c, args.gateway, args.via), daemon=True).start()

if __name__ == "__main__":
    main()
