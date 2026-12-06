import json, os, socket, struct, time
from http.server import BaseHTTPRequestHandler, HTTPServer

def dns_query(server, timeout=4.0):
    # minimal DNS A query for example.com
    tid = 0x1234
    hdr = struct.pack(">HHHHHH", tid, 0x0100, 1, 0, 0, 0)
    q = b""
    for part in "example.com".split("."):
        q += bytes([len(part)]) + part.encode()
    q += b"\x00" + struct.pack(">HH", 1, 1)
    pkt = hdr + q
    t0 = time.time()
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(timeout)
        s.sendto(pkt, (server, 53))
        data, _ = s.recvfrom(2048)
        ms = int((time.time() - t0) * 1000)
        ok = len(data) >= 12 and struct.unpack(">H", data[:2])[0] == tid
        return {"server": server, "udp53": "ok" if ok else "bad-response",
                "bytes": len(data), "ms": ms}
    except Exception as e:
        return {"server": server, "udp53": "fail", "error": type(e).__name__ + ": " + str(e),
                "ms": int((time.time() - t0) * 1000)}
    finally:
        try: s.close()
        except Exception: pass

def tcp_check(host, port, timeout=4.0):
    t0 = time.time()
    try:
        s = socket.create_connection((host, port), timeout=timeout)
        s.close()
        return {"host": host, "port": port, "tcp": "ok", "ms": int((time.time() - t0) * 1000)}
    except Exception as e:
        return {"host": host, "port": port, "tcp": "fail", "error": type(e).__name__ + ": " + str(e)}

def udp_echo_check(host, port, payload=b"ping", timeout=4.0):
    # send a UDP datagram; most WG endpoints won't reply to garbage, so
    # 'sent-no-reply' is inconclusive for that host, errors are informative.
    try:
        ip = socket.gethostbyname(host)
    except Exception as e:
        return {"host": host, "resolve": "fail", "error": str(e)}
    t0 = time.time()
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(timeout)
        s.sendto(payload, (ip, port))
        try:
            data, _ = s.recvfrom(2048)
            return {"host": host, "ip": ip, "port": port, "udp": "reply", "bytes": len(data),
                    "ms": int((time.time() - t0) * 1000)}
        except socket.timeout:
            return {"host": host, "ip": ip, "port": port, "udp": "sent-no-reply (inconclusive)",
                    "ms": int((time.time() - t0) * 1000)}
    except Exception as e:
        return {"host": host, "ip": ip, "port": port, "udp": "fail",
                "error": type(e).__name__ + ": " + str(e)}
    finally:
        try: s.close()
        except Exception: pass

class H(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.startswith("/probe"):
            body = {
                "dns_udp": [dns_query("1.1.1.1"), dns_query("8.8.8.8")],
                "tcp": [tcp_check("1.1.1.1", 443)],
                "wg_endpoints": [
                    udp_echo_check("nl-ams.prod.surfshark.com", 51820),
                    udp_echo_check("engage.cloudflareclient.com", 2408),
                ],
            }
        else:
            body = {"ok": True, "service": "dc-proxy-probe"}
        raw = json.dumps(body).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)
    def log_message(self, *a):
        pass

if __name__ == "__main__":
    port = int(os.environ.get("PORT", "10000"))
    HTTPServer(("0.0.0.0", port), H).serve_forever()
