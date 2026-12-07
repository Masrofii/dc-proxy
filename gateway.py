#!/usr/bin/env python3
"""DC proxy gateway v2: WARP + Surfshark exits, country targeting, sticky sessions.

Inbound (one port, $PORT):
  - GET /                       status JSON (also the Render health check)
  - HTTP proxy requests         CONNECT and absolute-URI, Proxy-Authorization auth.
                                Works when the gateway is reached over raw TCP
                                (Railway, a VPS, a tunnel). Render's edge rejects
                                CONNECT, so on Render use the WebSocket tunnel.
  - GET /tunnel (WebSocket)     WSS tunnel used by the PC bridge (client/bridge.py).
                                Query: to=host:port. Auth: Authorization Basic header,
                                same username grammar as the proxy auth.

Username grammar (password is always GATEWAY_PASS):
  <user>                    rotate the featured pool
  <user>-warp              WARP exits
  <user>-<cc>               country rotate, cc = 2 letter code (de, nl, us, ...)
  <user>-<slug>             one city, e.g. <user>-nl-ams
  ... plus -s-<id>          sticky session: the same exit (same IP) is kept for
                            STICKY_MINUTES for every connection with that id,
                            e.g. <user>-nl-s-1234 or <user>-warp-s-777
"""
import base64, hashlib, json, os, random, re, select, socket, subprocess, threading, time
from urllib.parse import urlparse, parse_qs

PORT = int(os.environ.get("PORT", "10000"))
GATE_USER = os.environ.get("GATEWAY_USER", "commandor")
GATE_PASS = os.environ.get("GATEWAY_PASS", "")
SS_KEY = os.environ.get("SS_PRIVATE_KEY", "")
STICKY_TTL = int(os.environ.get("STICKY_MINUTES", "10")) * 60
MAX_EXITS = 8
FEATURED = ["warp", "nl-ams", "de-fra", "uk-lon", "us-nyc", "ae-dub", "eg-cai", "tr-ist", "sg-sng", "jp-tok"]

EXITS = {}
COUNTRIES = {}
LOCK = threading.Lock()
RUNNING = {}
NEXT_PORT = [42000]
RR = {}
STICKY = {}  # (base_selector, session_id) -> (slug, expires)

def load_surfshark():
    try:
        data = json.load(open(os.path.join(os.path.dirname(__file__), "exits.json")))
    except Exception:
        data = []
    for e in data:
        EXITS[e["slug"]] = (
            "[Interface]\nAddress = 10.14.0.2/16\nPrivateKey = " + SS_KEY + "\n"
            "[Peer]\nPublicKey = " + e["pubkey"] + "\nEndpoint = " + e["endpoint"] + "\n"
            "AllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 25\n"
        )
        COUNTRIES.setdefault(e["slug"].split("-")[0], []).append(e["slug"])

def make_warp():
    for i in (1, 2):
        d = f"/tmp/warp{i}"
        os.makedirs(d, exist_ok=True)
        prof = os.path.join(d, "wgcf-profile.conf")
        try:
            if not os.path.exists(prof):
                subprocess.run("wgcf register --accept-tos", shell=True, cwd=d, timeout=60, capture_output=True)
                subprocess.run("wgcf generate", shell=True, cwd=d, timeout=30, capture_output=True)
            if os.path.exists(prof):
                EXITS[f"warp{i}"] = open(prof).read()
        except Exception as e:
            print("warp setup failed", i, e, flush=True)

def resolve_base(base):
    """Return a concrete exit slug for a non-sticky base selector, or None."""
    if base in ("", "rotate"):
        pool = [s for s in FEATURED if s == "warp" or s in EXITS]
        if not pool: return None
        with LOCK:
            RR["featured"] = RR.get("featured", 0) + 1
            pick = pool[RR["featured"] % len(pool)]
    elif base == "warp":
        cands = [k for k in EXITS if re.fullmatch(r"warp\d+", k)]
        if not cands: return None
        pick = random.choice(cands)
    elif base in EXITS:
        pick = base
    elif base in COUNTRIES:
        pool = COUNTRIES[base]
        with LOCK:
            RR[base] = RR.get(base, 0) + 1
            pick = pool[RR[base] % len(pool)]
    else:
        return None
    if pick == "warp":
        cands = [k for k in EXITS if re.fullmatch(r"warp\d+", k)]
        return random.choice(cands) if cands else None
    return pick

def pick_exit(base, session):
    if not session:
        return resolve_base(base)
    key = (base, session)
    now = time.time()
    with LOCK:
        cur = STICKY.get(key)
        if cur and cur[1] > now:
            return cur[0]
    slug = resolve_base(base)
    if slug:
        with LOCK:
            STICKY[key] = (slug, now + STICKY_TTL)
            if len(STICKY) > 500:
                for k in [k for k, v in STICKY.items() if v[1] <= now]:
                    del STICKY[k]
    return slug

def parse_user(user):
    """-> (base, session) or None when the user does not match GATE_USER."""
    if user == GATE_USER:
        return "", None
    if not user.startswith(GATE_USER + "-"):
        return None
    rest = user[len(GATE_USER) + 1:]
    session = None
    m = re.search(r"-s-([A-Za-z0-9]+)$", rest)
    if m:
        session = m.group(1)
        rest = rest[:m.start()]
    if rest == "s" or rest.startswith("s-"):
        session = rest[2:] if rest.startswith("s-") else session
        rest = ""
    return rest, session

def check_auth(header_value):
    """-> (base, session) or None."""
    if not GATE_PASS or not header_value or not header_value.startswith("Basic "):
        return None
    try:
        user, _, pw = base64.b64decode(header_value[6:]).decode().partition(":")
    except Exception:
        return None
    if pw != GATE_PASS:
        return None
    return parse_user(user)

def socks_port_for(slug):
    with LOCK:
        if slug in RUNNING:
            proc, port, _ = RUNNING[slug]
            if proc.poll() is None:
                RUNNING[slug] = (proc, port, time.time())
                return port
            del RUNNING[slug]
        conf = EXITS.get(slug)
        if conf is None:
            return None
        if len(RUNNING) >= MAX_EXITS:
            old = min(RUNNING, key=lambda k: RUNNING[k][2])
            try: RUNNING[old][0].terminate()
            except Exception: pass
            del RUNNING[old]
        port = NEXT_PORT[0]; NEXT_PORT[0] += 1
        path = f"/tmp/exit-{slug}.conf"
        with open(path, "w") as f:
            f.write(conf + f"\n[Socks5]\nBindAddress = 127.0.0.1:{port}\n")
        proc = subprocess.Popen(["wireproxy", "-c", path], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        RUNNING[slug] = (proc, port, time.time())
    for _ in range(30):
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=1); s.close()
            return port
        except Exception:
            time.sleep(0.3)
    return None

def socks5_connect(socks_port, host, port):
    s = socket.create_connection(("127.0.0.1", socks_port), timeout=15)
    s.sendall(b"\x05\x01\x00")
    if s.recv(2) != b"\x05\x00":
        raise OSError("socks greeting failed")
    try:
        req = b"\x05\x01\x00\x01" + socket.inet_aton(host) + port.to_bytes(2, "big")
    except OSError:
        hb = host.encode()
        req = b"\x05\x01\x00\x03" + bytes([len(hb)]) + hb + port.to_bytes(2, "big")
    s.sendall(req)
    head = s.recv(4)
    if len(head) < 4 or head[1] != 0:
        raise OSError("socks connect failed")
    atyp = head[3]
    if atyp == 1: s.recv(4)
    elif atyp == 3: s.recv(s.recv(1)[0])
    elif atyp == 4: s.recv(16)
    s.recv(2)
    return s

def relay(a, b):
    for s in (a, b):
        try: s.setblocking(False)
        except Exception: pass
    pair = {a: b, b: a}
    while True:
        try:
            r, _, _ = select.select([a, b], [], [], 120)
        except Exception:
            break
        if not r: break
        for s in r:
            try: data = s.recv(65536)
            except Exception: return
            if not data: return
            try: pair[s].sendall(data)
            except Exception: return

# ---------- WebSocket tunnel ----------
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

def ws_accept(key):
    return base64.b64encode(hashlib.sha1((key + WS_GUID).encode()).digest()).decode()

def ws_send(sock, payload, lock):
    n = len(payload)
    if n < 126: head = bytes([0x82, n])
    elif n < 65536: head = bytes([0x82, 126]) + n.to_bytes(2, "big")
    else: head = bytes([0x82, 127]) + n.to_bytes(8, "big")
    with lock:
        sock.sendall(head + payload)

def ws_recv_frames(sock, buf):
    """Generator of (opcode, payload); buf is a bytearray carried across calls."""
    while True:
        while len(buf) < 2:
            chunk = sock.recv(65536)
            if not chunk: return
            buf += chunk
        b0, b1 = buf[0], buf[1]
        opcode = b0 & 0x0F
        masked = b1 & 0x80
        ln = b1 & 0x7F
        idx = 2
        if ln == 126:
            while len(buf) < 4:
                buf += sock.recv(65536)
            ln = int.from_bytes(buf[2:4], "big"); idx = 4
        elif ln == 127:
            while len(buf) < 10:
                buf += sock.recv(65536)
            ln = int.from_bytes(buf[2:10], "big"); idx = 10
        mask = b""
        if masked:
            while len(buf) < idx + 4:
                buf += sock.recv(65536)
            mask = bytes(buf[idx:idx + 4]); idx += 4
        while len(buf) < idx + ln:
            chunk = sock.recv(65536)
            if not chunk: return
            buf += chunk
        payload = bytes(buf[idx:idx + ln])
        del buf[:idx + ln]
        if masked:
            payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        yield opcode, payload

def handle_tunnel(client, target_qs, headers):
    auth = check_auth(headers.get("authorization", ""))
    if auth is None:
        client.sendall(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n")
        client.close(); return
    base, session = auth
    to = (target_qs.get("to") or [""])[0]
    host, _, p = to.partition(":")
    if not host:
        client.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
        client.close(); return
    slug = pick_exit(base, session)
    sport = socks_port_for(slug) if slug else None
    if sport is None:
        client.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
        client.close(); return
    try:
        upstream = socks5_connect(sport, host, int(p or 443))
    except Exception:
        client.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
        client.close(); return
    key = headers.get("sec-websocket-key", "")
    client.sendall(("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                    f"Sec-WebSocket-Accept: {ws_accept(key)}\r\n\r\n").encode())
    send_lock = threading.Lock()
    stop = threading.Event()
    def up_to_ws():
        try:
            while not stop.is_set():
                data = upstream.recv(65536)
                if not data: break
                ws_send(client, data, send_lock)
        except Exception: pass
        stop.set()
    t = threading.Thread(target=up_to_ws, daemon=True); t.start()
    buf = bytearray()
    try:
        for opcode, payload in ws_recv_frames(client, buf):
            if opcode == 8: break
            if opcode == 9:
                ws_send(client, payload, send_lock); continue
            if payload:
                upstream.sendall(payload)
    except Exception:
        pass
    stop.set()
    try: upstream.close()
    except Exception: pass
    try: client.close()
    except Exception: pass

# ---------- main HTTP handling ----------
def handle(client):
    try:
        client.settimeout(30)
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = client.recv(4096)
            if not chunk:
                client.close(); return
            buf += chunk
            if len(buf) > 65536:
                client.close(); return
        head, _, rest = buf.partition(b"\r\n\r\n")
        lines = head.decode("latin1").split("\r\n")
        parts = lines[0].split(" ")
        if len(parts) < 2:
            client.close(); return
        method, target = parts[0].upper(), parts[1]
        headers = {}
        for l in lines[1:]:
            if ":" in l:
                k, v = l.split(":", 1); headers[k.strip().lower()] = v.strip()
        if target.startswith("/tunnel") and headers.get("upgrade", "").lower() == "websocket":
            qs = parse_qs(urlparse(target).query)
            handle_tunnel(client, qs, headers)
            return
        if method == "GET" and target == "/":
            body = json.dumps({"ok": True, "service": "dc-proxy", "exits": len(EXITS),
                               "countries": len(COUNTRIES), "running": list(RUNNING),
                               "sticky_sessions": len(STICKY)}).encode()
            client.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
                           + str(len(body)).encode() + b"\r\n\r\n" + body)
            client.close(); return
        auth = check_auth(headers.get("proxy-authorization", ""))
        if auth is None:
            client.sendall(b"HTTP/1.1 407 Proxy Authentication Required\r\n"
                           b"Proxy-Authenticate: Basic realm=\"dc-proxy\"\r\nContent-Length: 0\r\n\r\n")
            client.close(); return
        base, session = auth
        slug = pick_exit(base, session)
        sport = socks_port_for(slug) if slug else None
        if sport is None:
            client.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
            client.close(); return
        if method == "CONNECT":
            host, _, p = target.partition(":")
            upstream = socks5_connect(sport, host, int(p or 443))
            client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            if rest: upstream.sendall(rest)
            client.settimeout(None)
            relay(client, upstream)
        else:
            u = urlparse(target)
            if not u.hostname:
                client.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
                client.close(); return
            upstream = socks5_connect(sport, u.hostname, u.port or (443 if u.scheme == "https" else 80))
            path = u.path or "/"
            if u.query: path += "?" + u.query
            new_head = f"{method} {path} HTTP/1.1\r\n" + "\r\n".join(
                l for l in lines[1:] if not l.lower().startswith(("proxy-authorization", "proxy-connection"))) + "\r\n\r\n"
            upstream.sendall(new_head.encode("latin1") + rest)
            client.settimeout(None)
            relay(client, upstream)
    except Exception:
        try: client.close()
        except Exception: pass

def main():
    load_surfshark()
    threading.Thread(target=make_warp, daemon=True).start()
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(128)
    print(f"dc-proxy gateway v2 on :{PORT}, {len(EXITS)} surfshark exits, {len(COUNTRIES)} countries", flush=True)
    while True:
        c, _ = srv.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()

if __name__ == "__main__":
    main()
