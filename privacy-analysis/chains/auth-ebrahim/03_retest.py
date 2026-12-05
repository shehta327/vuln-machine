#!/usr/bin/env python3
"""Step 5 (re-test): replay every Broken Authentication exploit against the PATCHED
build and confirm each one now fails. Target defaults to the patched container on
http://localhost:3001; pass a URL to override. Read-only against the local lab only.

For each exploit we assert the request is now rejected AND the corresponding Juice Shop
challenge stays unsolved. Positive controls confirm the fixes did not break legit use.
"""
import base64
import hashlib
import hmac
import json
import pathlib
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2] / "common"))
import requests  # noqa: E402

URL = sys.argv[1] if len(sys.argv) > 1 else "http://localhost:3001"
DOMAIN = "juice-sh.op"
PASS, FAIL = "PASS", "FAIL"
results = []


def check(name, condition, detail=""):
    tag = PASS if condition else FAIL
    results.append((tag, name, detail))
    print(f"[{tag}] {name}" + (f"  — {detail}" if detail else ""))


def solved(keys):
    r = requests.get(f"{URL}/api/Challenges", timeout=10)
    return {c["key"]: bool(c.get("solved")) for c in r.json()["data"] if c["key"] in keys}


def reset(email, answer, new="pwned", xff=None, code=None):
    h = {"Content-Type": "application/json"}
    if xff:
        h["X-Forwarded-For"] = xff
    body = {"email": email, "answer": answer, "new": new, "repeat": new}
    if code is not None:
        body["resetCode"] = code
    return requests.post(f"{URL}/rest/user/reset-password", json=body, headers=h, timeout=10)


def sqli_login(email_payload):
    r = requests.post(f"{URL}/rest/user/login", json={"email": email_payload, "password": "x"}, timeout=10)
    try:
        return r.json().get("authentication", {}).get("token")
    except ValueError:
        return None


def b64u(d):
    return base64.urlsafe_b64encode(d).decode().rstrip("=")


def forge_none(email):
    h = b64u(json.dumps({"alg": "none", "typ": "JWT"}, separators=(",", ":")).encode())
    p = b64u(json.dumps({"status": "success", "data": {"id": 999, "email": email, "role": "admin"},
                         "iat": int(time.time()), "exp": 9999999999}, separators=(",", ":")).encode())
    return f"{h}.{p}."


def forge_hs256(email, key):
    h = b64u(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    p = b64u(json.dumps({"status": "success", "data": {"id": 998, "email": email, "role": "admin"},
                         "iat": int(time.time()), "exp": 9999999999}, separators=(",", ":")).encode())
    sig = hmac.new(key, f"{h}.{p}".encode(), hashlib.sha256).digest()
    return f"{h}.{p}.{b64u(sig)}"


def main():
    print(f"=== Re-test against PATCHED build: {URL} ===\n")
    keys = ["resetPasswordJimChallenge", "resetPasswordBenderChallenge", "resetPasswordMortyChallenge",
            "changePasswordBenderChallenge", "jwtUnsignedChallenge", "jwtForgedChallenge"]

    # 1-3) Password resets with the (public) security answer but NO out-of-band code -> blocked
    for name, email, ans in [("Reset Jim", f"jim@{DOMAIN}", "Samuel"),
                             ("Reset Bender", f"bender@{DOMAIN}", "Stop'n'Drop"),
                             ("Reset Morty", f"morty@{DOMAIN}", "5N0wb41L")]:
        r = reset(email, ans)
        check(f"{name}: answer-only reset blocked", r.status_code == 401,
              f"HTTP {r.status_code}: {r.text[:60]}")

    # 3b) Morty rate-limit bypass no longer helps: rotating X-Forwarded-For does not grant a reset
    r = reset(f"morty@{DOMAIN}", "5N0wb41L", xff="203.0.113.77")
    check("Reset Morty: X-Forwarded-For bypass blocked", r.status_code == 401, f"HTTP {r.status_code}")

    # 4) Change Bender's password without current password -> blocked
    tok = sqli_login("bender@juice-sh.op'--")
    r = requests.get(f"{URL}/rest/user/change-password",
                     params={"new": "slurmCl4ssic", "repeat": "slurmCl4ssic"},
                     headers={"Authorization": f"Bearer {tok}"}, timeout=10)
    check("Change Bender: no-current-password change blocked", r.status_code == 401,
          f"HTTP {r.status_code}: {r.text[:60]}")

    # 5) Unsigned JWT (alg:none) -> rejected at a protected endpoint
    tn = forge_none(f"jwtn3d@{DOMAIN}")
    r = requests.get(f"{URL}/rest/basket/1", headers={"Authorization": f"Bearer {tn}"}, timeout=10)
    check("JWT alg:none forgery rejected (protected route)", r.status_code == 401, f"HTTP {r.status_code}")

    # 6) HS256 key-confusion -> rejected at a protected endpoint
    pub = (pathlib.Path(__file__).resolve().parents[3] / "encryptionkeys" / "jwt.pub").read_text().strip().encode()
    th = forge_hs256(f"rsa_lord@{DOMAIN}", pub)
    r = requests.get(f"{URL}/rest/basket/1", headers={"Authorization": f"Bearer {th}"}, timeout=10)
    check("JWT HS256 key-confusion rejected (protected route)", r.status_code == 401, f"HTTP {r.status_code}")

    # 7) Forged tokens on routes guarded only by isAuthorized()/denyAll() (express-jwt 0.1.3).
    # /rest/basket also checks the server's login map, so it alone does not prove the guard works.
    ta = forge_none(f"admin@{DOMAIN}")
    codes = [requests.get(f"{URL}/api/Users", headers={"Authorization": f"Bearer {t}"}, timeout=10).status_code for t in (ta, th)]
    check("Forged tokens rejected by isAuthorized() (GET /api/Users)", codes == [401, 401], f"HTTP {codes}")
    r = requests.put(f"{URL}/api/Feedbacks/1", json={"comment": "x"}, headers={"Authorization": f"Bearer {ta}"}, timeout=10)
    check("Forged token rejected by denyAll() (PUT /api/Feedbacks/1)", r.status_code == 401, f"HTTP {r.status_code}")

    # Also hit whoami with both forged tokens so the challenge-detection middleware runs
    for t in (tn, th):
        requests.get(f"{URL}/rest/user/whoami", headers={"Authorization": f"Bearer {t}"}, timeout=10)

    # Challenge scoreboard must still show all six UNSOLVED
    st = solved(keys)
    check("All six challenges remain UNSOLVED on the patched build",
          all(v is False for v in st.values()), json.dumps(st))

    # ---- Positive controls: legitimate use still works ----
    print("\n--- positive controls (fixes must not break legit use) ---")
    # a) normal login + whoami works
    lr = requests.post(f"{URL}/rest/user/login", json={"email": f"jim@{DOMAIN}", "password": "ncc-1701"}, timeout=10)
    jt = lr.json().get("authentication", {}).get("token") if lr.status_code == 200 else None
    who = requests.get(f"{URL}/rest/user/whoami", headers={"Authorization": f"Bearer {jt}"}, timeout=10) if jt else None
    check("Legit login + genuine RS256 token accepted", bool(jt) and who is not None and who.status_code == 200,
          f"login HTTP {lr.status_code}")
    # b) a genuine token still passes the isAuthorized() guard
    ur = requests.get(f"{URL}/api/Users", headers={"Authorization": f"Bearer {jt}"}, timeout=10) if jt else None
    check("Genuine token accepted by isAuthorized() (GET /api/Users)", ur is not None and ur.status_code == 200,
          f"HTTP {ur.status_code if ur is not None else 'n/a'}")

    print("\n=== SUMMARY ===")
    npass = sum(1 for t, *_ in results if t == PASS)
    print(f"{npass}/{len(results)} checks passed")
    sys.exit(0 if npass == len(results) else 1)


if __name__ == "__main__":
    main()
