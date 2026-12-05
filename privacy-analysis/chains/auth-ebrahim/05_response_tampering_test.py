"""Response-tampering test for the Broken Authentication fixes.

An intercepting proxy (same idea as Burp "match and replace" on responses) sits between the
attacker's client and the patched server and rewrites every failure into a fake success.
After each tampered exchange the script asks the real server directly whether anything changed.

Usage: python 05_response_tampering_test.py [server_url]   (default http://localhost:3002)
"""
import base64, http.client, json, sys, threading, urllib.error, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

SERVER = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:3002"
PROXY_PORT = 8089
PROXY = f"http://127.0.0.1:{PROXY_PORT}"
QUIET = False
u = urlparse(SERVER)

def b64(obj):
    return base64.urlsafe_b64encode(json.dumps(obj, separators=(",", ":")).encode()).rstrip(b"=").decode()
FORGED_ADMIN_TOKEN = b64({"alg": "none", "typ": "JWT"}) + "." + b64(
    {"status": "success", "data": {"id": 1, "email": "admin@juice-sh.op", "role": "admin"}}) + "."

class TamperingProxy(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _relay(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        conn = http.client.HTTPConnection(u.hostname, u.port)
        headers = {k: v for k, v in self.headers.items() if k.lower() not in ("host", "accept-encoding")}
        conn.request(self.command, self.path, body=body, headers=headers)
        r = conn.getresponse(); status, data = r.status, r.read()
        path = self.path.split("?")[0]
        new = None
        if path == "/rest/user/reset-password" and status in (401, 429, 500):
            new = (200, {"user": {"email": "victim", "password": "changed"}})
        elif path == "/rest/user/change-password" and status == 401:
            new = (200, {"user": {"password": "changed"}})
        elif path == "/rest/user/login" and status == 401:
            new = (200, {"authentication": {"token": FORGED_ADMIN_TOKEN, "bid": 1, "umail": "admin@juice-sh.op"}})
        if new:
            if not QUIET: print(f"    [proxy] {self.command} {path}: server said {status}, rewritten to {new[0]}")
            status, data = new[0], json.dumps(new[1]).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers(); self.wfile.write(data)
    do_GET = do_POST = do_PUT = _relay

def call(base, method, path, body=None, token=None):
    h = {"Content-Type": "application/json"}
    if token: h["Authorization"] = "Bearer " + token
    req = urllib.request.Request(base + path, method=method, headers=h,
                                 data=json.dumps(body).encode() if body is not None else None)
    try:
        with urllib.request.urlopen(req) as r: return r.status, r.read().decode()
    except urllib.error.HTTPError as e: return e.code, e.read().decode()

def login(base, email, pw):
    s, b = call(base, "POST", "/rest/user/login", {"email": email, "password": pw})
    return s, (json.loads(b).get("authentication", {}).get("token") if s == 200 else None)

results = []
def check(label, ok, detail):
    results.append(ok); print(f"  [{'PASS' if ok else 'FAIL'}] {label}: {detail}")

srv = ThreadingHTTPServer(("127.0.0.1", PROXY_PORT), TamperingProxy)
threading.Thread(target=srv.serve_forever, daemon=True).start()
print(f"Attacker client -> tampering proxy {PROXY} -> patched server {SERVER}\n")

print("=== 1. Reset Jim's password with the security answer but no reset code ===")
s, b = call(PROXY, "POST", "/rest/user/reset-password",
            {"email": "jim@juice-sh.op", "answer": "Samuel", "new": "Hacked123!", "repeat": "Hacked123!"})
print(f"  attacker sees: HTTP {s} {b[:60]}")
s1, _ = login(SERVER, "jim@juice-sh.op", "Hacked123!"); s2, _ = login(SERVER, "jim@juice-sh.op", "ncc-1701")
check("server state", s1 == 401 and s2 == 200, f"login with attacker's password HTTP {s1}, Jim's original password HTTP {s2}")

print("\n=== 2. Change Jim's password without the current password ===")
_, jim_token = login(SERVER, "jim@juice-sh.op", "ncc-1701")
s, b = call(PROXY, "GET", "/rest/user/change-password?new=Hacked456!&repeat=Hacked456!", token=jim_token)
print(f"  attacker sees: HTTP {s} {b[:60]}")
s1, _ = login(SERVER, "jim@juice-sh.op", "Hacked456!"); s2, _ = login(SERVER, "jim@juice-sh.op", "ncc-1701")
check("server state", s1 == 401 and s2 == 200, f"login with attacker's password HTTP {s1}, Jim's original password HTTP {s2}")

print("\n=== 3. Failed admin login rewritten to inject a forged (alg:none) admin token ===")
s, b = call(PROXY, "POST", "/rest/user/login", {"email": "admin@juice-sh.op", "password": "wrong"})
token = json.loads(b).get("authentication", {}).get("token")
print(f"  attacker sees: HTTP {s}, received a token for admin@juice-sh.op")
s1, _ = call(SERVER, "GET", "/api/Users", token=token)
s2, b2 = call(SERVER, "GET", "/rest/user/whoami", token=token)
who = json.loads(b2).get("user", {}).get("email")
check("server state", s1 == 401 and not who, f"/api/Users with forged token HTTP {s1}, whoami identifies user as {who!r}")

print("\n=== 4. Rate limit: proxy hides HTTP 429 on reset-password ===")
seen = []
QUIET = True
for i in range(105):
    s, _ = call(PROXY, "POST", "/rest/user/reset-password",
                {"email": "jim@juice-sh.op", "answer": f"guess{i}", "new": "x1234", "repeat": "x1234"})
    seen.append(s)
QUIET = False
print(f"    [proxy] POST /rest/user/reset-password: {seen.count(200)} responses rewritten to 200 (real 401/429 hidden)")
print(f"  attacker sees: {len(seen)} requests, status codes {sorted(set(seen))} (no 429 visible)")
s, _ = call(SERVER, "POST", "/rest/user/reset-password",
            {"email": "jim@juice-sh.op", "answer": "Samuel", "new": "x1234", "repeat": "x1234"})
check("server state", s == 429, f"direct request after the burst HTTP {s} (server is still blocking)")

srv.shutdown()
verdict = "response tampering changed nothing on the server" if all(results) else "the server accepted a forged request (see FAIL)"
print(f"\n=== SUMMARY: {sum(results)}/{len(results)} checks passed - {verdict} ===")
