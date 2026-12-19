/*
 * OWASP Juice Shop — lib/insecurity.ts (ВИПРАВЛЕНА версія, варіант 13).
 * Профіль аудиту: криптографічні недоліки.
 * Усі зміни позначено коментарем [РГР-13 FIX Fn] з поясненням «БУЛО → СТАЛО».
 *
 * Підсумок виправлень:
 *   F1 (CWE-327/916) — MD5 для паролів       → scrypt + сіль + перець
 *   F2 (CWE-321/798) — приватний ключ у коді  → ключ з оточення/файлу поза webroot
 *   F3 (CWE-798)     — HMAC-секрет у коді      → секрет з оточення
 *   F4 (CWE-347)     — слабка перевірка JWT    → сувора перевірка алгоритму RS256
 *   F5 (CWE-330)     — купон через z85         → купон із HMAC-підписом
 */
import fs from 'node:fs'
import crypto from 'node:crypto'
import { type Request, type Response, type NextFunction } from 'express'
import { type UserModel } from '@juice-shop/models/user'
import expressJwt from 'express-jwt'
import jwt from 'jsonwebtoken'
import jws from 'jws'
import * as utils from './utils'

export const publicKey = fs ? fs.readFileSync('encryptionkeys/jwt.pub', 'utf8') : 'placeholder-public-key'

/*
 * [РГР-13 FIX F2] Приватний ключ підпису JWT (CWE-321, CWE-798).
 * БУЛО: const privateKey = '-----BEGIN RSA PRIVATE KEY-----\r\nMIICXAIBAA...'
 *   — ключ лежав прямо в коді, поширювався з репозиторієм і його історією,
 *     тож будь-хто з доступом до коду міг підписати власний токен (F4).
 * СТАЛО: ключ читається з оточення JWT_PRIVATE_KEY або з файлу поза webroot
 *   (encryptionkeys/jwt.key, який у .gitignore і не віддається keyServer-ом).
 */
const privateKey = process.env.JWT_PRIVATE_KEY ?? fs.readFileSync('encryptionkeys/jwt.key', 'utf8')
export const getPrivateKey = (): string => privateKey

/*
 * [РГР-13 FIX F1] Хешування паролів (CWE-327, CWE-916).
 * БУЛО: export const hash = (data) => crypto.createHash('md5')...
 *   — MD5 швидкий і без солі: мільярди кандидатів/с на GPU, однакові паролі
 *     дають однакові хеші, можливі райдужні таблиці.
 * СТАЛО: scrypt (RFC 7914, пам'ятевитратний KDF; N=16384, r=8, p=1) із сіллю
 *   (16 випадкових байтів на кожен пароль) і перцем (таємний ключ інсталяції
 *   через HMAC перед хешуванням). Звіряння — за сталий час (timingSafeEqual).
 *   scrypt вбудований у Node (crypto), тож не потребує нативних залежностей.
 */
const PEPPER = process.env.PASSWORD_PEPPER ?? ''
const SCRYPT = { N: 16384, r: 8, p: 1, keylen: 32 }

export const hashPassword = (password: string): string => {
  const salt = crypto.randomBytes(16)
  const pre = crypto.createHmac('sha256', PEPPER).update(password).digest()
  const dk = crypto.scryptSync(pre, salt, SCRYPT.keylen, { N: SCRYPT.N, r: SCRYPT.r, p: SCRYPT.p })
  return 'scrypt$' + salt.toString('hex') + '$' + dk.toString('hex')
}

export const comparePassword = (password: string, stored: string): boolean => {
  try {
    const [tag, saltHex, hashHex] = String(stored).split('$')
    if (tag !== 'scrypt') return false
    const pre = crypto.createHmac('sha256', PEPPER).update(password).digest()
    const dk = crypto.scryptSync(pre, Buffer.from(saltHex, 'hex'), hashHex.length / 2,
                                 { N: SCRYPT.N, r: SCRYPT.r, p: SCRYPT.p })
    return crypto.timingSafeEqual(Buffer.from(hashHex, 'hex'), dk)
  } catch {
    return false
  }
}

/*
 * [РГР-13 FIX F3] Секрет HMAC для deluxe-токенів (CWE-798).
 * БУЛО: crypto.createHmac('sha256', 'pa4qacea4VK9t9nGv7yZtwmj')
 *   — секрет захардкоджено; знаючи його, зловмисник підробляв deluxe-токен.
 * СТАЛО: секрет береться з оточення HMAC_SECRET (у промисловому середовищі —
 *   з менеджера секретів); fallback — випадкове значення на час роботи процесу.
 */
const HMAC_SECRET = process.env.HMAC_SECRET ?? crypto.randomBytes(32).toString('hex')
export const hmac = (data: string) => crypto.createHmac('sha256', HMAC_SECRET).update(data).digest('hex')

export const cutOffPoisonNullByte = (str: string) => {
  const nullByte = '%00'
  return str.includes(nullByte) ? str.substring(0, str.indexOf(nullByte)) : str
}

export const isAuthorized = () => expressJwt(({ secret: publicKey }) as any)
export const denyAll = () => expressJwt({ secret: '' + Math.random() } as any)

/*
 * [РГР-13 FIX F4] Видача та перевірка JWT (CWE-347).
 * БУЛО: verify викликав jws.verify(token, publicKey) без контролю алгоритму —
 *   приймалися токени зі слабким/підміненим алгоритмом; ключ підпису витікав (F2).
 * СТАЛО: підпис і перевірка лише алгоритмом RS256 (явно), ключ — з оточення.
 */
export const authorize = (user = {}) => jwt.sign(user, privateKey, { expiresIn: '6h', algorithm: 'RS256' })
export const verify = (token: string): boolean => {
  if (!token) return false
  try {
    jwt.verify(token, publicKey, { algorithms: ['RS256'] })  // перевірка алгоритму
    return true
  } catch {
    return false
  }
}
export const decode = (token: string) => jws.decode(token)?.payload

export const roles = { customer: 'customer', deluxe: 'deluxe', accounting: 'accounting', admin: 'admin' }

export const deluxeToken = (email: string) =>
  crypto.createHmac('sha256', HMAC_SECRET).update(email + roles.deluxe).digest('hex')

/*
 * [РГР-13 FIX F5] Купони знижок (CWE-330).
 * БУЛО: generateCoupon → z85.encode(MMMYY-знижка); discountFromCoupon → z85.decode.
 *   z85 — це кодування, а не підпис: зловмисник сам кодує «DEC26-80» і отримує знижку.
 * СТАЛО: купон = base64(payload + '|' + HMAC(payload)); при перевірці підпис
 *   звіряється, підроблений купон відхиляється.
 */
export const generateCoupon = (discount: number, date = new Date()): string => {
  const payload = utils.toMMMYY(date) + '-' + discount
  const sig = crypto.createHmac('sha256', HMAC_SECRET).update(payload).digest('hex').slice(0, 10)
  return Buffer.from(payload + '|' + sig).toString('base64')
}

export const discountFromCoupon = (coupon?: string): number | undefined => {
  if (!coupon) return undefined
  try {
    const [payload, sig] = Buffer.from(coupon, 'base64').toString().split('|')
    if (!payload || !sig) return undefined
    const expected = crypto.createHmac('sha256', HMAC_SECRET).update(payload).digest('hex').slice(0, 10)
    if (!crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) return undefined
    const [validity, discount] = payload.split('-')
    return utils.toMMMYY(new Date()) === validity ? parseInt(discount, 10) : undefined
  } catch {
    return undefined
  }
}
