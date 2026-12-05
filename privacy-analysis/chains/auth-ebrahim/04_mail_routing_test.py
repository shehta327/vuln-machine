import json, re, time, urllib.request, urllib.error
JS, MP = "http://localhost:3002", "http://localhost:8025"
def call(method, url, body=None, headers=None):
    req = urllib.request.Request(url, method=method, data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Content-Type": "application/json", **(headers or {})})
    try:
        with urllib.request.urlopen(req) as r: return r.status, r.read().decode()
    except urllib.error.HTTPError as e: return e.code, e.read().decode()
def inbox():
    _, b = call("GET", MP + "/api/v1/messages?limit=100"); return json.loads(b)["messages"]
def code_in(msg_id):
    _, b = call("GET", f"{MP}/api/v1/message/{msg_id}"); return re.search(r"reset code is: (\S+)", json.loads(b)["Text"]).group(1)
call("DELETE", MP + "/api/v1/messages")

new = f"routing.test.{int(time.time())}@example.com"
s, b = call("POST", JS + "/api/Users", {"email": new, "password": "Start123!", "passwordRepeat": "Start123!"})
uid = json.loads(b)["data"]["id"]
s2, _ = call("POST", JS + "/api/SecurityAnswers", {"UserId": uid, "answer": "blue", "SecurityQuestionId": 1})
print(f"[setup] registered {new} (id {uid}) -> {s}, security answer -> {s2}\n")

print("=== Phase 1: request a reset code for each account ===")
targets = ["admin@juice-sh.op", "jim@juice-sh.op", "bjoern.kimminich@gmail.com", "bjoern@owasp.org", new, "nobody@nowhere.test"]
for e in targets:
    s, b = call("POST", JS + "/rest/user/reset-password", {"email": e})
    print(f"  {e:<40} HTTP {s}  {json.loads(b).get('message')}")
time.sleep(3)

print("\n=== Who received each email (Mailpit) ===")
msgs = inbox(); by_account = {}
for m in msgs:
    _, full = call("GET", f"{MP}/api/v1/message/{m['ID']}")
    acct = re.search(r"requested for (\S+)\.", json.loads(full)["Text"]).group(1)
    by_account[acct] = m
for e in targets:
    m = by_account.get(e)
    print(f"  {e:<40} -> {', '.join(t['Address'] for t in m['To']) if m else '(no email)'}")

print("\n=== Phase 2: complete the new user's reset with the emailed code ===")
code = code_in(by_account[new]["ID"])
reset = {"email": new, "answer": "blue", "new": "NewPass456!", "repeat": "NewPass456!", "resetCode": code}
s, _ = call("POST", JS + "/rest/user/reset-password", reset); print(f"  reset with emailed code            HTTP {s}")
s, _ = call("POST", JS + "/rest/user/login", {"email": new, "password": "NewPass456!"}); print(f"  login with new password            HTTP {s}")
s, _ = call("POST", JS + "/rest/user/login", {"email": new, "password": "Start123!"}); print(f"  login with old password            HTTP {s}")
s, _ = call("POST", JS + "/rest/user/reset-password", {**reset, "new": "Again789!", "repeat": "Again789!"}); print(f"  replay same code                   HTTP {s}")
s, _ = call("POST", JS + "/rest/user/reset-password", {**reset, "resetCode": "000000"}); print(f"  wrong code                         HTTP {s}")

print("\n=== Phase 2: seeded account (jim) using the code forwarded to the lab inbox ===")
code = code_in(by_account["jim@juice-sh.op"]["ID"])
s, _ = call("POST", JS + "/rest/user/reset-password", {"email": "jim@juice-sh.op", "answer": "Samuel", "new": "Jim12345!", "repeat": "Jim12345!", "resetCode": code})
print(f"  reset jim with forwarded code      HTTP {s}")
s, _ = call("POST", JS + "/rest/user/login", {"email": "jim@juice-sh.op", "password": "Jim12345!"}); print(f"  login jim with new password        HTTP {s}")
