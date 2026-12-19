/*
 * OWASP Juice Shop — lib/insecurity.ts (ОРИГІНАЛ, вразлива версія).
 * База для порівняння. Вразливі місця профілю позначено [F1]..[F5].
 */
import fs from 'node:fs'
import crypto from 'node:crypto'
import { type Request, type Response, type NextFunction } from 'express'
import { type UserModel } from '@juice-shop/models/user'
import expressJwt from 'express-jwt'
import jwt from 'jsonwebtoken'
import jws from 'jws'
import * as utils from './utils'
// @ts-expect-error FIXME no typescript definitions for z85
import * as z85 from 'z85'

export const publicKey = fs ? fs.readFileSync('encryptionkeys/jwt.pub', 'utf8') : 'placeholder-public-key'

// [F2] CWE-321/798 — приватний ключ підпису JWT заданий у коді
const privateKey = '-----BEGIN RSA PRIVATE KEY-----\r\nMIICXAIBAAKBgQDNwqLEe9wgTXCbC7+RPdDbBbeqjdbs4kOPOIGzqLpXvJXlxxW8iMz0EaM4BKUqYsIa+ndv3NAn2RxCd5ubVdJJcX43zO6Ko0TFEZx/65gY3BE0O6syCEmUP4qbSd6exou/F+WTISzbQ5FBVPVmhnYhG/kpwt/cIxK5iUn5hm+4tQIDAQABAoGBAI+8xiPoOrA+...\r\n-----END RSA PRIVATE KEY-----'

// [F1] CWE-327/916 — MD5 для паролів (швидкий, без солі)
export const hash = (data: string) => crypto.createHash('md5').update(data).digest('hex')
// [F3] CWE-798 — секрет HMAC захардкоджено
export const hmac = (data: string) => crypto.createHmac('sha256', 'pa4qacea4VK9t9nGv7yZtwmj').update(data).digest('hex')

export const cutOffPoisonNullByte = (str: string) => {
  const nullByte = '%00'
  return str.includes(nullByte) ? str.substring(0, str.indexOf(nullByte)) : str
}

export const isAuthorized = () => expressJwt(({ secret: publicKey }) as any)
export const denyAll = () => expressJwt({ secret: '' + Math.random() } as any)
export const authorize = (user = {}) => jwt.sign(user, privateKey, { expiresIn: '6h', algorithm: 'RS256' })
// [F4] CWE-347 — перевірка підпису без контролю алгоритму
export const verify = (token: string) => token ? (jws.verify as any)(token, publicKey) : false
export const decode = (token: string) => jws.decode(token)?.payload

export const roles = { customer: 'customer', deluxe: 'deluxe', accounting: 'accounting', admin: 'admin' }
export const deluxeToken = (email: string) => {
  const h = crypto.createHmac('sha256', privateKey)
  return h.update(email + roles.deluxe).digest('hex')
}

// [F5] CWE-330 — купон через зворотне кодування z85 (не підпис)
export const generateCoupon = (discount: number, date = new Date()) => {
  const coupon = utils.toMMMYY(date) + '-' + discount
  return z85.encode(coupon)
}
export const discountFromCoupon = (coupon?: string) => {
  if (!coupon) return undefined
  const decoded = z85.decode(coupon)
  if (decoded && (hasValidFormat(decoded.toString()) != null)) {
    const parts = decoded.toString().split('-')
    if (utils.toMMMYY(new Date()) === parts[0]) return parseInt(parts[1])
  }
}
function hasValidFormat (coupon: string) {
  return coupon.match(/(JAN|FEB|MAR|APR|MAY|JUN|JUL|AUG|SEP|OCT|NOV|DEC)[0-9]{2}-[0-9]{2}/)
}
