# Login Support Team (6★) — Self-Exploitation Guide with Reasoning
Challenge: **Login Support Team** · Category: Security Misconfiguration · 6★
Goal: log in as the support team using their ORIGINAL credentials — no SQL injection.

## Root cause (what the bug IS)
The support account's password is a **hardcoded seed credential committed to the public
source repository**: `data/static/users.yml`
```
- email: support            # becomes support@juice-sh.op
  password: 'J6aVjTgOpRs@?5l!Zkq2AYnCE@RF$P'
  ...
```
OWASP Juice Shop is open-source, so this file is public on GitHub. Anyone who fingerprints
the app can read the seeded password and authenticate — no exploitation of a running
service needed. This is **secrets-in-source-control** (OWASP A05: Security Misconfiguration)
with a direct privacy impact: full takeover of the support account.

## Steps (with the WHY)
1. **Fingerprint the app as OWASP Juice Shop** (the logo/title, or `GET /rest/admin/application-version`).
   *Why:* the whole premise is that it's open-source, so its seed data is publicly readable.
2. **Find the leaked credential in the public source**: `data/static/users.yml`, the `support`
   user → email `support@juice-sh.op`, password `J6aVjTgOpRs@?5l!Zkq2AYnCE@RF$P`.
   *Why:* this is the data leak — a real attacker just reads it on the project's GitHub.
3. **Log in** at `http://localhost:3000/#/login`:
   - Email: `support@juice-sh.op`
   - Password: `J6aVjTgOpRs@?5l!Zkq2AYnCE@RF$P`
   *Why:* you use the ACTUAL leaked password (no SQLi, no bypass) — exactly what the
   challenge requires ("original user credentials").
4. Challenge solves.

## Data-privacy angle + fix
Hardcoded/committed credentials = Security Misconfiguration with direct privacy impact
(unauthorised access to a real account; the password hash is also MD5/crackable).
Fix: never commit secrets to source; load them from environment/secrets manager; ROTATE
any credential that has been committed (rotation, not just removal — git history keeps it);
add secret-scanning (e.g. gitleaks) to CI to block future leaks.
This complements the SQLi chain: it shows credentials can be compromised via a completely
different vector (misconfiguration) — no injection at all.

## Evidence (evidence/before/)
- support-01-leaked-cred.png  — the password visible in data/static/users.yml
- support-02-login.png        — the login form with support@juice-sh.op
- support-03-solved.png       — logged in as support + solved banner + Score Board
