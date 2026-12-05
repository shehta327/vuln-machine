/*
 * [SECURITY FEATURE - Broken Authentication] Out-of-band delivery of the password-reset code.
 *
 * The password reset now requires a short-lived code in addition to the (guessable) security
 * answer. That code is delivered OUT OF BAND to the account owner (by email), so an attacker who
 * merely looks up the public security answer cannot complete a reset.
 *
 * Security notes:
 *  - SMTP credentials come from environment variables ONLY. They are never hard-coded and never
 *    committed to source control. Configure them at deploy time, e.g. for Gmail:
 *        SMTP_HOST=smtp.gmail.com  SMTP_PORT=587  SMTP_SECURE=false
 *        SMTP_USER=<sending account>  SMTP_PASS=<Gmail App Password>
 *        RESET_MAIL_FROM="OWASP Juice Shop <no-reply@juice-sh.op>"
 *  - TLS is always required (implicit TLS on 465, or STARTTLS on 587), so the code is encrypted
 *    in transit.
 *  - The code is NEVER returned in an HTTP response and NEVER logged in production.
 *
 * Recipient routing:
 *  - Accounts registered by users receive the code at their own registered address.
 *  - Built-in (seeded) accounts from data/static/users.yml have no real owner: most use the fake
 *    application domain (e.g. admin@juice-sh.op), and two use real third-party addresses that must
 *    never be mailed. Their codes go to SEEDED_RESET_MAIL_TO (the lab tester's inbox) instead; if
 *    that variable is unset, no email is sent for them at all.
 */
import nodemailer from 'nodemailer'
import config from 'config'
import { loadStaticUserData } from '../data/staticData'

let transporter: ReturnType<typeof nodemailer.createTransport> | null = null
let seededEmails: Promise<Set<string>> | null = null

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

// Full addresses of the built-in accounts, built the same way data/datacreator.ts creates them.
async function getSeededEmails () {
  if (!seededEmails) {
    const domain = config.get<string>('application.domain')
    seededEmails = loadStaticUserData().then(users => new Set(
      (users ?? []).map(u => (u.customDomain ? u.email : `${u.email}@${domain}`).toLowerCase())
    ))
  }
  return await seededEmails
}

async function resolveRecipient (accountEmail: string) {
  const isSeeded = (await getSeededEmails()).has(accountEmail.toLowerCase())
  return isSeeded ? process.env.SEEDED_RESET_MAIL_TO : accountEmail
}

export async function sendResetCode (accountEmail: string, code: string) {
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
    const to = await resolveRecipient(accountEmail)
    if (!to) return // built-in account and no lab inbox configured: send nothing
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
