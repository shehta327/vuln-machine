/*
 * Copyright (c) 2014-2024 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import fs from 'fs'
import crypto from 'crypto'
import { type Request, type Response, type NextFunction } from 'express'
import { type UserModel } from 'models/user'
import expressJwt from 'express-jwt'
import jwt from 'jsonwebtoken'
import jws from 'jws'
import sanitizeHtmlLib from 'sanitize-html'
import sanitizeFilenameLib from 'sanitize-filename'
import * as utils from './utils'
// @ts-expect-error FIXME no typescript definitions for bcryptjs :(
import * as bcrypt from 'bcryptjs'

/* jslint node: true */
// eslint-disable-next-line @typescript-eslint/prefer-ts-expect-error
// @ts-expect-error FIXME no typescript definitions for z85 :(
import * as z85 from 'z85'

export const publicKey = fs ? fs.readFileSync('encryptionkeys/jwt.pub', 'utf8') : 'placeholder-public-key'
const privateKey = '-----BEGIN RSA PRIVATE KEY-----\r\nMIICXAIBAAKBgQDNwqLEe9wgTXCbC7+RPdDbBbeqjdbs4kOPOIGzqLpXvJXlxxW8iMz0EaM4BKUqYsIa+ndv3NAn2RxCd5ubVdJJcX43zO6Ko0TFEZx/65gY3BE0O6syCEmUP4qbSd6exou/F+WTISzbQ5FBVPVmhnYhG/kpwt/cIxK5iUn5hm+4tQIDAQABAoGBAI+8xiPoOrA+KMnG/T4jJsG6TsHQcDHvJi7o1IKC/hnIXha0atTX5AUkRRce95qSfvKFweXdJXSQ0JMGJyfuXgU6dI0TcseFRfewXAa/ssxAC+iUVR6KUMh1PE2wXLitfeI6JLvVtrBYswm2I7CtY0q8n5AGimHWVXJPLfGV7m0BAkEA+fqFt2LXbLtyg6wZyxMA/cnmt5Nt3U2dAu77MzFJvibANUNHE4HPLZxjGNXN+a6m0K6TD4kDdh5HfUYLWWRBYQJBANK3carmulBwqzcDBjsJ0YrIONBpCAsXxk8idXb8jL9aNIg15Wumm2enqqObahDHB5jnGOLmbasizvSVqypfM9UCQCQl8xIqy+YgURXzXCN+kwUgHinrutZms87Jyi+D8Br8NY0+Nlf+zHvXAomD2W5CsEK7C+8SLBr3k/TsnRWHJuECQHFE9RA2OP8WoaLPuGCyFXaxzICThSRZYluVnWkZtxsBhW2W8z1b8PvWUE7kMy7TnkzeJS2LSnaNHoyxi7IaPQUCQCwWU4U+v4lD7uYBw00Ga/xt+7+UqFPlPVdz1yyr4q24Zxaw0LgmuEvgU5dycq8N7JxjTubX0MIRR+G9fmDBBl8=\r\n-----END RSA PRIVATE KEY-----'

interface ResponseWithUser {
  status: string
  data: UserModel
  iat: number
  exp: number
  bid: number
}

interface IAuthenticatedUsers {
  tokenMap: Record<string, ResponseWithUser>
  idMap: Record<string, string>
  put: (token: string, user: ResponseWithUser) => void
  get: (token: string) => ResponseWithUser | undefined
  tokenOf: (user: UserModel) => string | undefined
  from: (req: Request) => ResponseWithUser | undefined
  updateFrom: (req: Request, user: ResponseWithUser) => any
}

export const hash = (data: string) => crypto.createHash('md5').update(data).digest('hex')
export const hmac = (data: string) => crypto.createHmac('sha256', 'pa4qacea4VK9t9nGv7yZtwmj').update(data).digest('hex')

// [SECURITY FIX - Cryptographic Failure] Passwords must NOT be stored as unsalted MD5
// (see hash() above, which models/user.ts calls on save). bcrypt is salted and
// deliberately slow, so it defeats rainbow-table and offline dictionary attacks.
// Integration (merge together with the login fix, as login verifies the password):
//   models/user.ts  -> store with security.hashPassword(clearTextPassword)
//   routes/login.ts -> fetch the user by email (parameterised), then
//                      security.comparePassword(inputPassword, user.password)
const BCRYPT_SALT_ROUNDS = 10
export const hashPassword = (clearTextPassword: string) => bcrypt.hashSync(clearTextPassword, BCRYPT_SALT_ROUNDS)
export const comparePassword = (clearTextPassword: string, passwordHash: string) => bcrypt.compareSync(clearTextPassword, passwordHash)

export const cutOffPoisonNullByte = (str: string) => {
  const nullByte = '%00'
  if (utils.contains(str, nullByte)) {
    return str.substring(0, str.indexOf(nullByte))
  }
  return str
}

// [SECURITY FIX - Broken Authentication / JWT] Only accept tokens that pass our own RS256 check.
// The bundled express-jwt 0.1.3 verifies with its own jsonwebtoken 0.1.0, which ignores the
// `algorithms` option and accepts an unsigned alg:none token for any identity. So every route
// guard checks the token with verifyRs256 (below) before express-jwt ever sees it.
const unauthorized = (message: string) => Object.assign(new Error(message), { name: 'UnauthorizedError', status: 401 })
const expressJwtRs256 = expressJwt(({ secret: publicKey, algorithms: ['RS256'] }) as any)
export const isAuthorized = () => (req: Request, res: Response, next: NextFunction) => {
  const [scheme, token] = (req.headers.authorization ?? '').split(' ')
  if (/^Bearer$/i.test(scheme) && verifyRs256(token) === null) {
    next(unauthorized('invalid_token')); return
  }
  expressJwtRs256(req, res, next)
}
// denyAll used a random HMAC secret, which an alg:none token skips entirely; reject outright.
export const denyAll = () => (req: Request, res: Response, next: NextFunction) => { next(unauthorized('access_denied')) }
export const authorize = (user = {}) => jwt.sign(user, privateKey, { expiresIn: '6h', algorithm: 'RS256' })
// The bundled jsonwebtoken (0.4.0) ignores the `algorithms` option, so we verify the token
// ourselves with Node crypto: reject anything that is not RS256, has no signature (alg:none),
// fails the RSA signature check, or is expired. This defeats alg:none and RSA->HMAC
// key-confusion forgeries regardless of the vulnerable library.
const rsaPublicKey = crypto.createPublicKey(publicKey)
export const verifyRs256 = (token: string) => {
  try {
    if (!token) return null
    const parts = token.split('.')
    if (parts.length !== 3 || !parts[2]) return null
    const header = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8'))
    if (header.alg !== 'RS256') return null
    const v = crypto.createVerify('RSA-SHA256')
    v.update(parts[0] + '.' + parts[1])
    v.end()
    if (!v.verify(rsaPublicKey, Buffer.from(parts[2], 'base64url'))) return null
    const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'))
    if (payload.exp && Date.now() / 1000 > payload.exp) return null
    return payload
  } catch {
    return null
  }
}
export const verify = (token: string) => verifyRs256(token) !== null
export const decode = (token: string) => { return jws.decode(token)?.payload }

// [SECURITY FIX - Broken Authentication] Out-of-band, time-limited password-reset code.
// A password reset must not be grantable from a guessable/public security answer alone,
// so the reset flow now also requires a short-lived code delivered out-of-band (email).
// Stateless HMAC (keyed by the server's private key) so no extra storage is needed.
const RESET_CODE_TTL_MS = 15 * 60 * 1000
const resetCodeMac = (data: string) => crypto.createHmac('sha256', privateKey).update(data).digest('hex')
export const generateResetCode = (email: string) => {
  const exp = Date.now() + RESET_CODE_TTL_MS
  return `${exp}.${resetCodeMac(`${email}.${exp}`).slice(0, 32)}`
}
// Codes are single-use: once spent they are remembered until they would have expired anyway,
// so a captured code cannot be replayed. (In-memory is fine for a single-instance lab; a
// clustered deployment would keep this in a shared store such as Redis.)
const consumedResetCodes = new Set<string>()
export const verifyResetCode = (email: string, code: string) => {
  if (!code || typeof code !== 'string' || !code.includes('.')) return false
  if (consumedResetCodes.has(code)) return false
  const [expStr, sig] = code.split('.')
  const exp = Number(expStr)
  if (!Number.isFinite(exp) || Date.now() > exp) return false
  const expected = resetCodeMac(`${email}.${exp}`).slice(0, 32)
  const a = Buffer.from(sig)
  const b = Buffer.from(expected)
  return a.length === b.length && crypto.timingSafeEqual(a, b)
}
export const consumeResetCode = (code: string) => { if (code) consumedResetCodes.add(code) }

export const sanitizeHtml = (html: string) => sanitizeHtmlLib(html)
export const sanitizeLegacy = (input = '') => input.replace(/<(?:\w+)\W+?[\w]/gi, '')
export const sanitizeFilename = (filename: string) => sanitizeFilenameLib(filename)
export const sanitizeSecure = (html: string): string => {
  const sanitized = sanitizeHtml(html)
  if (sanitized === html) {
    return html
  } else {
    return sanitizeSecure(sanitized)
  }
}

export const authenticatedUsers: IAuthenticatedUsers = {
  tokenMap: {},
  idMap: {},
  put: function (token: string, user: ResponseWithUser) {
    this.tokenMap[token] = user
    this.idMap[user.data.id] = token
  },
  get: function (token: string) {
    return token ? this.tokenMap[utils.unquote(token)] : undefined
  },
  tokenOf: function (user: UserModel) {
    return user ? this.idMap[user.id] : undefined
  },
  from: function (req: Request) {
    const token = utils.jwtFrom(req)
    return token ? this.get(token) : undefined
  },
  updateFrom: function (req: Request, user: ResponseWithUser) {
    const token = utils.jwtFrom(req)
    this.put(token, user)
  }
}

export const userEmailFrom = ({ headers }: any) => {
  return headers ? headers['x-user-email'] : undefined
}

export const generateCoupon = (discount: number, date = new Date()) => {
  const coupon = utils.toMMMYY(date) + '-' + discount
  return z85.encode(coupon)
}

export const discountFromCoupon = (coupon: string) => {
  if (coupon) {
    const decoded = z85.decode(coupon)
    if (decoded && (hasValidFormat(decoded.toString()) != null)) {
      const parts = decoded.toString().split('-')
      const validity = parts[0]
      if (utils.toMMMYY(new Date()) === validity) {
        const discount = parts[1]
        return parseInt(discount)
      }
    }
  }
  return undefined
}

function hasValidFormat (coupon: string) {
  return coupon.match(/(JAN|FEB|MAR|APR|MAY|JUN|JUL|AUG|SEP|OCT|NOV|DEC)[0-9]{2}-[0-9]{2}/)
}

// vuln-code-snippet start redirectCryptoCurrencyChallenge redirectChallenge
export const redirectAllowlist = new Set([
  'https://github.com/juice-shop/juice-shop',
  'https://blockchain.info/address/1AbKfgvw9psQ41NbLi8kufDQTezwG8DRZm', // vuln-code-snippet vuln-line redirectCryptoCurrencyChallenge
  'https://explorer.dash.org/address/Xr556RzuwX6hg5EGpkybbv5RanJoZN17kW', // vuln-code-snippet vuln-line redirectCryptoCurrencyChallenge
  'https://etherscan.io/address/0x0f933ab9fcaaa782d0279c300d73750e1311eae6', // vuln-code-snippet vuln-line redirectCryptoCurrencyChallenge
  'http://shop.spreadshirt.com/juiceshop',
  'http://shop.spreadshirt.de/juiceshop',
  'https://www.stickeryou.com/products/owasp-juice-shop/794',
  'http://leanpub.com/juice-shop'
])

export const isRedirectAllowed = (url: string) => {
  let allowed = false
  for (const allowedUrl of redirectAllowlist) {
    allowed = allowed || url.includes(allowedUrl) // vuln-code-snippet vuln-line redirectChallenge
  }
  return allowed
}
// vuln-code-snippet end redirectCryptoCurrencyChallenge redirectChallenge

export const roles = {
  customer: 'customer',
  deluxe: 'deluxe',
  accounting: 'accounting',
  admin: 'admin'
}

export const deluxeToken = (email: string) => {
  const hmac = crypto.createHmac('sha256', privateKey)
  return hmac.update(email + roles.deluxe).digest('hex')
}

export const isAccounting = () => {
  return (req: Request, res: Response, next: NextFunction) => {
    const decodedToken = verify(utils.jwtFrom(req)) && decode(utils.jwtFrom(req))
    if (decodedToken?.data?.role === roles.accounting) {
      next()
    } else {
      res.status(403).json({ error: 'Malicious activity detected' })
    }
  }
}

export const isDeluxe = (req: Request) => {
  const decodedToken = verify(utils.jwtFrom(req)) && decode(utils.jwtFrom(req))
  return decodedToken?.data?.role === roles.deluxe && decodedToken?.data?.deluxeToken && decodedToken?.data?.deluxeToken === deluxeToken(decodedToken?.data?.email)
}

export const isCustomer = (req: Request) => {
  const decodedToken = verify(utils.jwtFrom(req)) && decode(utils.jwtFrom(req))
  return decodedToken?.data?.role === roles.customer
}

export const appendUserId = () => {
  return (req: Request, res: Response, next: NextFunction) => {
    try {
      req.body.UserId = authenticatedUsers.tokenMap[utils.jwtFrom(req)].data.id
      next()
    } catch (error: any) {
      res.status(401).json({ status: 'error', message: error })
    }
  }
}

export const updateAuthenticatedUsers = () => (req: Request, res: Response, next: NextFunction) => {
  const token = req.cookies.token || utils.jwtFrom(req)
  if (token) {
    const decoded = verifyRs256(token)
    if (decoded) {
      if (authenticatedUsers.get(token) === undefined) {
        authenticatedUsers.put(token, decoded)
        res.cookie('token', token)
      }
    }
  }
  next()
}
