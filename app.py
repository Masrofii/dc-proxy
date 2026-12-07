import json, os, re, subprocess, time
from http.server import BaseHTTPRequestHandler, HTTPServer

def sh(cmd, timeout=30, cwd=None):
    try:
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout, cwd=cwd)
        return r.returncode, (r.stdout + r.stderr).strip()
    except subprocess.TimeoutExpired:
        return -1, "timeout"

def trace_via_socks(port, tries=10):
    for _ in range(tries):
        rc, out = sh(f"curl -s --max-time 8 --socks5-hostname 127.0.0.1:{port} https://www.cloudflare.com/cdn-cgi/trace", timeout=12)
        if rc == 0 and "ip=" in out:
            d = dict(l.split("=", 1) for l in out.splitlines() if "=" in l)
            return {"ok": True, "ip": d.get("ip"), "loc": d.get("loc"), "colo": d.get("colo"), "warp": d.get("warp")}
        time.sleep(2)
    return {"ok": False, "last": out[-200:] if out else "", "rc": rc}

SS_CONF = """[Interface]
Address = 10.14.0.2/16
PrivateKey = {key}
[Peer]
PublicKey = Lxg3jAOKcBA9tGBtB6vEWMFl5LUEB6AwOpuniYn1cig=
Endpoint = nl-ams.prod.surfshark.com:51820
AllowedIPs = 0.0.0.0/0
[{section}]
BindAddress = 127.0.0.1:41001
"""

def test_surfshark():
    key = os.environ.get("SS_PRIVATE_KEY", "")
    if not key:
        return {"ok": False, "error": "SS_PRIVATE_KEY not set"}
    with open("/tmp/ss.conf", "w") as f:
        f.write(SS_CONF.format(key=key, section="Socks5"))
    p = subprocess.Popen(["wireproxy", "-c", "/tmp/ss.conf"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        return trace_via_socks(41001)
    finally:
        p.terminate()

def test_warp():
    os.makedirs("/tmp/warp", exist_ok=True)
    if not os.path.exists("/tmp/warp/wgcf-profile.conf"):
        rc, out = sh("wgcf register --accept-tos", timeout=60, cwd="/tmp/warp")
        if rc != 0:
            return {"ok": False, "step": "register", "error": out[-300:]}
        rc, out = sh("wgcf generate", timeout=30, cwd="/tmp/warp")
        if rc != 0:
            return {"ok": False, "step": "generate", "error": out[-300:]}
    prof = open("/tmp/warp/wgcf-profile.conf").read()
    conf = prof + "\n[Socks5]\nBindAddress = 127.0.0.1:41002\n"
    with open("/tmp/warp.conf", "w") as f:
        f.write(conf)
    p = subprocess.Popen(["wireproxy", "-c", "/tmp/warp.conf"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        return trace_via_socks(41002)
    finally:
        p.terminate()

def debug():
    out = {}
    rc, o = sh("ls -l /usr/local/bin/ | grep -E 'wireproxy|wgcf'; file /usr/local/bin/wireproxy /usr/local/bin/wgcf 2>/dev/null || true", timeout=15)
    out["bin"] = o[-500:]
    key = os.environ.get("SS_PRIVATE_KEY", "")
    if key:
        with open("/tmp/ss.conf", "w") as f:
            f.write(SS_CONF.format(key=key))
        rc, o = sh("timeout 6 wireproxy -c /tmp/ss.conf 2>&1 | head -30", timeout=15)
        out["wireproxy_ss"] = o[-800:]
    rc, o = sh("timeout 20 wgcf status 2>&1 | head -5", timeout=25, cwd="/tmp")
    out["wgcf"] = o[-300:]
    return out

def socksdebug():
    out = {}
    key = os.environ.get("SS_PRIVATE_KEY", "")
    with open("/tmp/ss.conf", "w") as f:
        f.write(SS_CONF.format(key=key, section="Socks5"))
    with open("/tmp/wp.log", "w") as lf:
        p = subprocess.Popen(["wireproxy", "-c", "/tmp/ss.conf"], stdout=lf, stderr=lf)
    time.sleep(5)
    out["alive"] = p.poll() is None
    rc, o = sh("cat /proc/net/tcp | awk 'NR>1 {print $2}' | head -20; echo ---; curl -v --max-time 8 --socks5-hostname 127.0.0.1:41001 https://www.cloudflare.com/cdn-cgi/trace 2>&1 | head -25", timeout=20)
    out["net"] = o[-1200:]
    rc, o = sh("tail -5 /tmp/wp.log", timeout=10)
    out["wp_log_tail"] = o[-500:]
    p.terminate()
    return out

def ssdebug():
    out = {}
    key = os.environ.get("SS_PRIVATE_KEY", "")
    with open("/tmp/ss.conf", "w") as f:
        f.write(SS_CONF.format(key=key, section="Socks5"))
    with open("/tmp/wp2.log", "w") as lf:
        p = subprocess.Popen(["wireproxy", "-c", "/tmp/ss.conf", "-i", "127.0.0.1:9080"], stdout=lf, stderr=lf)
    time.sleep(9)
    out["alive"] = p.poll() is None
    rc, o = sh("curl -s --max-time 6 http://127.0.0.1:9080/metrics", timeout=10)
    out["metrics"] = o[-900:]
    rc, o = sh("curl -s -o /dev/null -w '%{http_code}' --max-time 10 --socks5-hostname 127.0.0.1:41001 http://1.1.1.1/", timeout=15)
    out["http_via_tunnel_1.1.1.1"] = o[-100:]
    p.terminate()
    return out

class H(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.startswith("/ssdebug"):
            body = ssdebug()
        elif self.path.startswith("/socksdebug"):
            body = socksdebug()
        elif self.path.startswith("/debug"):
            body = debug()
        elif self.path.startswith("/wgtest"):
            body = {"surfshark_nl": test_surfshark(), "warp": test_warp()}
        else:
            body = {"ok": True, "service": "dc-proxy-probe", "ss_key_set": bool(os.environ.get("SS_PRIVATE_KEY"))}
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
