/*
 * Copyright (c) 2014-2023 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { Request, Response, NextFunction } from 'express'
import { UserModel } from 'models/user'

/* jslint node: true */
const crypto = require('crypto')
const jwt = require('jsonwebtoken')
const jws = require('jws')
const sanitizeHtml = require('sanitize-html')
const sanitizeFilename = require('sanitize-filename')
const utils = require('./utils')
const fs = require('fs')

const publicKey = fs.readFileSync('encryptionkeys/jwt.pub', 'utf8')
module.exports.publicKey = publicKey

// [РГР-13 FIX F2/F4] приватний ключ не в коді: з оточення або з файлу поза webroot
const privateKey = process.env.JWT_PRIVATE_KEY ?? fs.readFileSync('encryptionkeys/jwt.key', 'utf8')
const getPrivateKey = () => privateKey
module.exports.getPrivateKey = getPrivateKey

// [РГР-13 FIX F3/F5/F6] секрети з оточення (fallback — випадкове значення на час процесу)
const HMAC_SECRET = process.env.HMAC_SECRET ?? crypto.randomBytes(32).toString('hex')
const PEPPER = process.env.PASSWORD_PEPPER ?? ''
const SCRYPT = { N: 16384, r: 8, p: 1, keylen: 32 }

interface ResponseWithUser {
  status: string
  data: UserModel
  iat: number
  exp: number
  bid: number
}

interface IAuthenticatedUsers {
  tokenMap: { [key: string]: ResponseWithUser }
  idMap: {[key: string]: string}
  put: (token: string, user: ResponseWithUser) => void
  get: (token: string) => ResponseWithUser | undefined
  tokenOf: (user: UserModel) => string | undefined
  from: (req: Request) => ResponseWithUser | undefined
  updateFrom: (req: Request, user: ResponseWithUser) => any
}

// [РГР-13 FIX F1] несекретний відбиток (orderId/emailHash), НЕ пароль: md5 -> sha256
exports.hash = (data: string) => crypto.createHash('sha256').update(data).digest('hex')
exports.hmac = (data: string) => crypto.createHmac('sha256', HMAC_SECRET).update(data).digest('hex')

// [РГР-13 FIX F1] хешування паролів: md5 -> scrypt + сіль (на користувача) + перець
exports.hashPassword = (password: string): string => {
  const salt = crypto.randomBytes(16)
  const pre = crypto.createHmac('sha256', PEPPER).update(String(password)).digest()
  const dk = crypto.scryptSync(pre, salt, SCRYPT.keylen, { N: SCRYPT.N, r: SCRYPT.r, p: SCRYPT.p })
  return 'scrypt$' + salt.toString('hex') + '$' + dk.toString('hex')
}

exports.comparePassword = (password: string, stored: string): boolean => {
  try {
    const [tag, saltHex, hashHex] = String(stored).split('$')
    if (tag !== 'scrypt' || !saltHex || !hashHex) return false
    const pre = crypto.createHmac('sha256', PEPPER).update(String(password)).digest()
    const dk = crypto.scryptSync(pre, Buffer.from(saltHex, 'hex'), hashHex.length / 2, { N: SCRYPT.N, r: SCRYPT.r, p: SCRYPT.p })
    const a = Buffer.from(hashHex, 'hex')
    return a.length === dk.length && crypto.timingSafeEqual(a, dk)
  } catch {
    return false
  }
}

exports.cutOffPoisonNullByte = (str: string) => {
  const nullByte = '%00'
  if (utils.contains(str, nullByte)) {
    return str.substring(0, str.indexOf(nullByte))
  }
  return str
}

// [РГР-13 FIX F7] гейт автентифікації з контролем алгоритму (RS256), замість express-jwt без whitelisting
const requireValidToken = () => (req: Request, res: Response, next: NextFunction) => {
  const token = utils.jwtFrom(req) || (req.cookies ? req.cookies.token : undefined)
  if (token && verify(token)) {
    next()
  } else {
    res.status(401).json({ error: 'Unauthorized' })
  }
}
exports.isAuthorized = () => requireValidToken()
exports.denyAll = () => (req: Request, res: Response) => res.status(401).json({ error: 'Unauthorized' })

// [РГР-13 FIX F4/F7] видача та перевірка JWT лише алгоритмом RS256
exports.authorize = (user = {}) => jwt.sign(user, privateKey, { expiresIn: '6h', algorithm: 'RS256' })
const verify = (token: string): boolean => {
  if (!token) return false
  try {
    jwt.verify(token, publicKey, { algorithms: ['RS256'] })
    return true
  } catch {
    return false
  }
}
module.exports.verify = verify
const decode = (token: string) => { return jws.decode(token)?.payload }
module.exports.decode = decode

exports.sanitizeHtml = (html: string) => sanitizeHtml(html)
exports.sanitizeLegacy = (input = '') => input.replace(/<(?:\w+)\W+?[\w]/gi, '')
exports.sanitizeFilename = (filename: string) => sanitizeFilename(filename)
const sanitizeSecure = (html: string): string | null => {
  const sanitized = sanitizeHtml(html)
  if (sanitized === html) {
    return html
  } else {
    return sanitizeSecure(sanitized)
  }
}

module.exports.sanitizeSecure = sanitizeSecure

const authenticatedUsers: IAuthenticatedUsers = {
  tokenMap: {},
  idMap: {},
  put: function (token: string, user: {
    status: string
    data: UserModel
    iat: number
    exp: number
    bid: number
  }) {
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

module.exports.authenticatedUsers = authenticatedUsers

exports.userEmailFrom = ({ headers }: any) => {
  return headers ? headers['x-user-email'] : undefined
}

// [РГР-13 FIX F5] купон із HMAC-підписом (z85 — лише кодування, не підпис)
exports.generateCoupon = (discount: number, date = new Date()) => {
  const payload = utils.toMMMYY(date) + '-' + discount
  const sig = crypto.createHmac('sha256', HMAC_SECRET).update(payload).digest('hex').slice(0, 10)
  return Buffer.from(payload + '|' + sig).toString('base64')
}

exports.discountFromCoupon = (coupon: string) => {
  if (!coupon) return undefined
  try {
    const [payload, sig] = Buffer.from(coupon, 'base64').toString().split('|')
    if (!payload || !sig) return undefined
    const expected = crypto.createHmac('sha256', HMAC_SECRET).update(payload).digest('hex').slice(0, 10)
    if (sig.length !== expected.length || !crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) return undefined
    const [validity, discount] = payload.split('-')
    if (utils.toMMMYY(new Date()) === validity) {
      return parseInt(discount, 10)
    }
  } catch {
    return undefined
  }
  return undefined
}

const redirectAllowlist = new Set([
  'https://github.com/bkimminich/juice-shop',
  'https://blockchain.info/address/1AbKfgvw9psQ41NbLi8kufDQTezwG8DRZm',
  'https://explorer.dash.org/address/Xr556RzuwX6hg5EGpkybbv5RanJoZN17kW',
  'https://etherscan.io/address/0x0f933ab9fcaaa782d0279c300d73750e1311eae6',
  'http://shop.spreadshirt.com/juiceshop',
  'http://shop.spreadshirt.de/juiceshop',
  'https://www.stickeryou.com/products/owasp-juice-shop/794',
  'http://leanpub.com/juice-shop'
])
exports.redirectAllowlist = redirectAllowlist

exports.isRedirectAllowed = (url: string) => {
  let allowed = false
  for (const allowedUrl of redirectAllowlist) {
    allowed = allowed || url.includes(allowedUrl)
  }
  return allowed
}

const roles = {
  customer: 'customer',
  deluxe: 'deluxe',
  accounting: 'accounting',
  admin: 'admin'
}

module.exports.roles = roles

// [РГР-13 FIX F6] окремий секрет HMAC, а не приватний ключ підпису JWT
const deluxeToken = (email: string) => {
  const hmac = crypto.createHmac('sha256', HMAC_SECRET)
  return hmac.update(email + roles.deluxe).digest('hex')
}

module.exports.deluxeToken = deluxeToken

exports.isAccounting = () => {
  return (req: Request, res: Response, next: NextFunction) => {
    const decodedToken = verify(utils.jwtFrom(req)) && decode(utils.jwtFrom(req))
    if (decodedToken?.data?.role === exports.roles.accounting) {
      next()
    } else {
      res.status(403).json({ error: 'Malicious activity detected' })
    }
  }
}

exports.isDeluxe = (req: Request) => {
  const decodedToken = verify(utils.jwtFrom(req)) && decode(utils.jwtFrom(req))
  return decodedToken?.data?.role === exports.roles.deluxe && decodedToken?.data?.deluxeToken && decodedToken?.data?.deluxeToken === deluxeToken(decodedToken?.data?.email)
}

exports.isCustomer = (req: Request) => {
  const decodedToken = verify(utils.jwtFrom(req)) && decode(utils.jwtFrom(req))
  return decodedToken?.data?.role === exports.roles.customer
}

exports.appendUserId = () => {
  return (req: Request, res: Response, next: NextFunction) => {
    try {
      req.body.UserId = authenticatedUsers.tokenMap[utils.jwtFrom(req)].data.id
      next()
    } catch (error: any) {
      res.status(401).json({ status: 'error', message: error })
    }
  }
}

exports.updateAuthenticatedUsers = () => (req: Request, res: Response, next: NextFunction) => {
  const token = req.cookies.token || utils.jwtFrom(req)
  if (token) {
    jwt.verify(token, publicKey, { algorithms: ['RS256'] }, (err: Error | null, decoded: any) => {
      if (err === null) {
        if (authenticatedUsers.get(token) === undefined) {
          authenticatedUsers.put(token, decoded)
          res.cookie('token', token)
        }
      }
    })
  }
  next()
}
