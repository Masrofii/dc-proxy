#!/usr/bin/env python3
"""DC proxy gateway: HTTP proxy (CONNECT + absolute-URI) on $PORT.
Exits: Cloudflare WARP (wgcf accounts made at runtime) + 142 Surfshark
WireGuard locations (exits.json, public server data only). Each exit runs
as a wireproxy SOCKS5 on a loopback port, spawned on demand (LRU cap).
Auth: Proxy-Authorization Basic. Username selects the exit:
  <user>            rotate the featured pool
  <user>-warp       WARP only
  <user>-<slug>     one Surfshark location, e.g. <user>-nl-ams
"""
import base64, json, os, random, re, select, socket, subprocess, sys, threading, time
from urllib.parse import urlparse

PORT = int(os.environ.get("PORT", "10000"))
GATE_USER = os.environ.get("GATEWAY_USER", "commandor")
GATE_PASS = os.environ.get("GATEWAY_PASS", "")
SS_KEY = os.environ.get("SS_PRIVATE_KEY", "")
MAX_EXITS = 8
FEATURED = ["warp", "nl-ams", "de-fra", "uk-lon", "us-nyc", "ae-dub", "eg-cai", "tr-ist", "sg-sng", "jp-tok"]

EXITS = {}          # slug -> wireproxy conf text
LOCK = threading.Lock()
RUNNING = {}        # slug -> (proc, socks_port, last_used)
NEXT_PORT = [42000]
RR = [0]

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

def make_warp():
    for i in (1, 2):
        d = f"/tmp/warp{i}"
        os.makedirs(d, exist_ok=True)
        prof = os.path.join(d, "wgcf-profile.conf")
        try:
            if not os.path.exists(prof):
                subprocess.run("wgcf register --accept-tos", shell=True, cwd=d, timeout=60,
                               capture_output=True)
                subprocess.run("wgcf generate", shell=True, cwd=d, timeout=30, capture_output=True)
            if os.path.exists(prof):
                EXITS[f"warp{i}"] = open(prof).read()
        except Exception as e:
            print("warp setup failed", i, e, flush=True)
    if any(k.startswith("warp") for k in EXITS):
        EXITS["warp"] = None  # alias resolved at pick time

def socks_port_for(slug):
    real = slug
    if slug == "warp":
        cands = [k for k in EXITS if re.fullmatch(r"warp\d+", k)]
        if not cands:
            return None
        real = random.choice(cands)
    with LOCK:
        if real in RUNNING:
            proc, port, _ = RUNNING[real]
            if proc.poll() is None:
                RUNNING[real] = (proc, port, time.time())
                return port
            del RUNNING[real]
        conf = EXITS.get(real)
        if conf is None:
            return None
        if len(RUNNING) >= MAX_EXITS:
            old = min(RUNNING, key=lambda k: RUNNING[k][2])
            try: RUNNING[old][0].terminate()
            except Exception: pass
            del RUNNING[old]
        port = NEXT_PORT[0]; NEXT_PORT[0] += 1
        path = f"/tmp/exit-{real}.conf"
        with open(path, "w") as f:
            f.write(conf + f"\n[Socks5]\nBindAddress = 127.0.0.1:{port}\n")
        proc = subprocess.Popen(["wireproxy", "-c", path],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        RUNNING[real] = (proc, port, time.time())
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
        ip = socket.inet_aton(host)
        req = b"\x05\x01\x00\x01" + ip + port.to_bytes(2, "big")
    except OSError:
        hb = host.encode()
        req = b"\x05\x01\x00\x03" + bytes([len(hb)]) + hb + port.to_bytes(2, "big")
    s.sendall(req)
    head = s.recv(4)
    if len(head) < 4 or head[1] != 0:
        raise OSError(f"socks connect failed rep={head[1] if len(head)>1 else '?'}")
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
        if not r:
            break
        for s in r:
            try:
                data = s.recv(65536)
            except Exception:
                return
            if not data:
                return
            try:
                pair[s].sendall(data)
            except Exception:
                return

def pick_slug(selector):
    if selector in ("", "rotate"):
        pool = [s for s in FEATURED if s == "warp" or s in EXITS]
        with LOCK:
            RR[0] += 1
            return pool[RR[0] % len(pool)] if pool else None
    if selector == "warp" or selector in EXITS:
        return selector
    return None

def check_auth(header_value):
    if not GATE_PASS:
        return None
    if not header_value or not header_value.startswith("Basic "):
        return None
    try:
        user, _, pw = base64.b64decode(header_value[6:]).decode().partition(":")
    except Exception:
        return None
    if pw != GATE_PASS:
        return None
    if user == GATE_USER:
        return ""
    if user.startswith(GATE_USER + "-"):
        return user[len(GATE_USER) + 1:]
    return None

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
        if method == "GET" and target == "/":
            body = json.dumps({"ok": True, "service": "dc-proxy",
                               "exits": len(EXITS), "running": list(RUNNING)}).encode()
            client.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
                           + str(len(body)).encode() + b"\r\n\r\n" + body)
            client.close(); return
        selector = check_auth(headers.get("proxy-authorization", ""))
        if selector is None:
            client.sendall(b"HTTP/1.1 407 Proxy Authentication Required\r\n"
                           b"Proxy-Authenticate: Basic realm=\"dc-proxy\"\r\nContent-Length: 0\r\n\r\n")
            client.close(); return
        slug = pick_slug(selector)
        if slug is None:
            client.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
            client.close(); return
        sport = socks_port_for(slug)
        if sport is None:
            client.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
            client.close(); return
        if method == "CONNECT":
            host, _, p = target.partition(":")
            upstream = socks5_connect(sport, host, int(p or 443))
            client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            if rest:
                upstream.sendall(rest)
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
    print(f"dc-proxy gateway on :{PORT}, {len(EXITS)} surfshark exits", flush=True)
    while True:
        c, _ = srv.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()

if __name__ == "__main__":
    main()
