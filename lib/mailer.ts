/*
 * [SECURITY FEATURE - Broken Authentication] Out-of-band delivery of the password-reset code.
 *
 * The password reset now requires a short-lived code in addition to the (guessable) security
 * answer. That code is delivered OUT OF BAND to the account owner — here, by email — so that an
 * attacker who merely looks up the public security answer cannot complete a reset.
 *
 * Security notes:
 *  - SMTP credentials come from environment variables ONLY. They are never hard-coded and never
 *    committed to source control. Configure them at deploy time, e.g. for Gmail:
 *        SMTP_HOST=smtp.gmail.com  SMTP_PORT=465  SMTP_SECURE=true
 *        SMTP_USER=<sending account>  SMTP_PASS=<Gmail App Password>
 *        RESET_MAIL_FROM="OWASP Juice Shop <no-reply@juice-sh.op>"
 *  - The connection uses TLS (secure=true / port 465), so the code is encrypted in transit.
 *  - The code is NEVER returned in an HTTP response and NEVER logged in production.
 *
 * TESTING / DISCUSSION ONLY:
 *  - Set RESET_MAIL_TO to forward EVERY reset code to a single mailbox (e.g. the tester's inbox).
 *    This is how we "forward the code to my mail" for the demo. In production you MUST remove
 *    RESET_MAIL_TO so each code is sent to the account's own registered address (accountEmail).
 */
import nodemailer from 'nodemailer'

let transporter: ReturnType<typeof nodemailer.createTransport> | null = null

function getTransporter () {
  if (!process.env.SMTP_HOST) return null
  if (!transporter) {
    transporter = nodemailer.createTransport({
      host: process.env.SMTP_HOST,
      port: Number(process.env.SMTP_PORT ?? 465),
      secure: (process.env.SMTP_SECURE ?? 'true') === 'true',
      // When not using implicit TLS (e.g. port 587), still require STARTTLS so the code is
      // never sent over a plaintext connection.
      requireTLS: true,
      auth: process.env.SMTP_USER
        ? { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS }
        : undefined
    })
  }
  return transporter
}

export async function sendResetCode (accountEmail: string, code: string) {
  // TESTING override: forward to one mailbox when RESET_MAIL_TO is set; otherwise the account's own email.
  const to = process.env.RESET_MAIL_TO ?? accountEmail
  const from = process.env.RESET_MAIL_FROM ?? 'OWASP Juice Shop <no-reply@juice-sh.op>'
  const t = getTransporter()
  if (!t) {
    // No SMTP configured: fall back to a dev-only server log so the reset flow still works locally.
    if (process.env.NODE_ENV !== 'production') {
      console.log(`[reset-password] (SMTP not configured) code for ${accountEmail}: ${code}`)
    }
    return
  }
  try {
    await t.sendMail({
      from,
      to,
      subject: 'Your OWASP Juice Shop password-reset code',
      text:
        `A password reset was requested for ${accountEmail}.\n\n` +
        `Your reset code is: ${code}\n\n` +
        'This code expires in 15 minutes and can be used once. ' +
        'If you did not request a reset, you can safely ignore this email.'
    })
  } catch (err) {
    // Never surface delivery errors to the client and never block the reset flow on email failure.
    if (process.env.NODE_ENV !== 'production') {
      const message = err instanceof Error ? err.message : String(err)
      console.warn(`[reset-password] reset-code email could not be sent: ${message}`)
    }
  }
}
