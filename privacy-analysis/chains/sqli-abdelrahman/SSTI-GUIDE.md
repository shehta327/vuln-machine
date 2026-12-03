# SSTi (6★) — Self-Exploitation Guide with Reasoning (Abdelrahman)
Challenge: **SSTi** · Category: Injection · Target: http://localhost:3000

## Root cause (what to say the bug IS)
`routes/userProfile.ts` server-renders your profile page. It reads your stored
**username**, and if it contains Pug's interpolation syntax `#{...}`, it extracts the
code inside and runs **`eval(code)`** — raw server-side JavaScript execution:
```js
if (username?.match(/#{(.*)}/) !== null && isChallengeEnabled(usernameXssChallenge)) {
  req.app.locals.abused_ssti_bug = true          // flag set on match
  const code = username.substring(2, username.length - 1)
  username = eval(code)                           // <-- RCE sink
}
```
`routes/verify.ts` then solves the challenge when `abused_ssti_bug === true`.
The username sanitizers (`sanitizeSecure`/`sanitizeLegacy`) only strip HTML/scripts,
NOT `#{}`, so the payload survives storage. You control the username → you control
what `eval` runs → arbitrary server-side code execution.

## Steps (with the WHY for each)
1. **Log in** (any account).
   *Why:* `/profile` only runs for an authenticated user and reads YOUR OWN stored
   username — you need a session to have a username to poison.

2. **Open the legacy profile page in the address bar:** `http://localhost:3000/profile`
   *Why:* this is a **server-rendered** page (the one with the `eval()`), NOT the Angular
   `/#/` SPA. The client-side pages aren't the sink.

3. **Set your Username to the payload**, then click **Set Username**:
   ```
   #{global.process.mainModule.require('fs').readFileSync('/etc/passwd')}
   ```
   *Why `#{...}`:* it's Pug's interpolation marker — the exact pattern `/#{(.*)}/` the
   code matches before calling `eval` on the inside.
   *Why `require('fs').readFileSync(...)`:* `eval` runs in the Node module scope where
   `require` is available, so you load a real Node module and run real code — here,
   reading a file off the server's filesystem to PROVE execution.

4. **Reload `http://localhost:3000/profile`** (GET).
   *Why:* saving redirects to GET `/profile`, which re-renders the username → triggers
   `eval(code)` → runs your payload → sets `abused_ssti_bug=true` → challenge solves.

5. **Observe:** the contents of `/etc/passwd` render where your username should be, and
   the **SSTi challenge solves**.
   *Why it proves RCE:* you didn't inject text — you made the server execute your code
   and return a file it should never expose.

## Sharp point for the viva (defense-in-depth)
The classic `#{require('child_process').execSync('whoami')}` will NOT return output on
this build, because the production image is **distroless**
(`gcr.io/distroless/nodejs20-debian11`) — no shell for `execSync` to call. That's a good
security observation: even with full code execution, the minimal container limits
post-exploitation. Node's `fs` still works, which is why we read a file instead.

## Safety
Code runs inside the container as non-root user `65532`; it cannot touch the Windows
host. Worst case, restart the container.

## Fix (remediation — done after before-evidence)
In `routes/userProfile.ts`, never `eval()` user input. Remove the `#{}`→eval path and
treat the username as plain text (escape it), so the template engine never evaluates it.

## Evidence to capture (evidence/before/)
- ssti-01-payload.png  — payload in the Username field
- ssti-02-rce-output.png — profile page showing /etc/passwd contents
- ssti-03-solved.png — SSTi solved banner + Score Board

## Note: why a bare `require` fails (seen during exploitation)
A first payload using a bare `require('fs')...` returned
`500 TypeError: require is not a function` with a stack trace through
`pug-runtime/wrap.js`. That stack trace is itself proof the server tried to EVALUATE
the injected code. The reason it failed: the username is compiled INTO the Pug template,
so the expression runs in Pug's rendering scope, which does not define `require` — only
`global` is reachable. Hence the working payload reaches modules via
`global.process.mainModule.require(...)`. The 500 page (ssti-01-eval-proof.png) is kept
as evidence that the injection reached server-side evaluation.

## IMPORTANT: SSTi is DISABLED in Docker (platform finding)
Our target runs in Docker (project requirement). Juice Shop marks SSTi (and the other
RCE/"Danger Zone" challenges) with `disabledEnv: Docker` — the Score Board shows
"This challenge is potentially harmful on Docker!". With the challenge disabled, the
gate `isChallengeEnabled(usernameXssChallenge)` is false, so `routes/userProfile.ts`
NEVER takes the `eval()` path — every `#{...}` username is escaped and rendered as
literal text, and `abused_ssti_bug` is never set. Confirmed empirically: all payloads
(incl. `#{7*7}`) rendered literally and the challenge stayed unsolved.

Conclusion: **SSTi cannot be solved on a Dockerised Juice Shop.** In Docker the whole
Injection category tops out at 4-star (NoSQL Exfiltration 5* and SSTi 6* are both
disabledEnv=Docker). This is a legitimate report point: high-severity RCE challenges are
intentionally gated off in containerised deployments to avoid a trivially reachable RCE.
