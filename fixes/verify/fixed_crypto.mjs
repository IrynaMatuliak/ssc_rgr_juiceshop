import crypto from 'node:crypto'
import jwt from 'jsonwebtoken'

const PEPPER = process.env.PASSWORD_PEPPER ?? ''
const HMAC_SECRET = process.env.HMAC_SECRET ?? 'rgr13-test-hmac-secret'
const SCRYPT = { N: 16384, r: 8, p: 1, keylen: 32 }
const MMM = ['JAN', 'FEB', 'MAR', 'APR', 'MAY', 'JUN', 'JUL', 'AUG', 'SEP', 'OCT', 'NOV', 'DEC']
const mmmyy = (d = new Date()) => MMM[d.getMonth()] + String(d.getFullYear()).slice(-2)

const hashPassword = (p) => {
  const salt = crypto.randomBytes(16)
  const pre = crypto.createHmac('sha256', PEPPER).update(p).digest()
  const dk = crypto.scryptSync(pre, salt, SCRYPT.keylen, { N: SCRYPT.N, r: SCRYPT.r, p: SCRYPT.p })
  return 'scrypt$' + salt.toString('hex') + '$' + dk.toString('hex')
}
const comparePassword = (p, stored) => {
  try {
    const [tag, saltHex, hashHex] = String(stored).split('$')
    if (tag !== 'scrypt') return false
    const pre = crypto.createHmac('sha256', PEPPER).update(p).digest()
    const dk = crypto.scryptSync(pre, Buffer.from(saltHex, 'hex'), hashHex.length / 2,
                                 { N: SCRYPT.N, r: SCRYPT.r, p: SCRYPT.p })
    return crypto.timingSafeEqual(Buffer.from(hashHex, 'hex'), dk)
  } catch { return false }
}
const hmac = (d) => crypto.createHmac('sha256', HMAC_SECRET).update(d).digest('hex')
const deluxeToken = (e) => crypto.createHmac('sha256', HMAC_SECRET).update(e + 'deluxe').digest('hex')

const genCoupon = (disc, d = new Date()) => {
  const p = mmmyy(d) + '-' + disc
  const s = crypto.createHmac('sha256', HMAC_SECRET).update(p).digest('hex').slice(0, 10)
  return Buffer.from(p + '|' + s).toString('base64')
}
const discountFromCoupon = (c) => {
  try {
    const [p, s] = Buffer.from(c, 'base64').toString().split('|')
    if (!p || !s) return null
    const e = crypto.createHmac('sha256', HMAC_SECRET).update(p).digest('hex').slice(0, 10)
    if (s.length !== e.length || !crypto.timingSafeEqual(Buffer.from(s), Buffer.from(e))) return null
    const [v, disc] = p.split('-')
    return mmmyy() === v ? parseInt(disc, 10) : null
  } catch { return null }
}
const verifyToken = (token, pub) => {
  try { jwt.verify(token, pub, { algorithms: ['RS256'] }); return true } catch { return false }
}
const serveKey = (f) => {
  if (f.includes('/') || f.includes('\\') || f.includes('..')) return 'deny'
  return f.endsWith('.pub') ? 'allow' : 'deny'
}

const [op, ...a] = process.argv.slice(2)
const out = (v) => process.stdout.write(String(v))

async function main () {
  switch (op) {
    case 'hash': out(await hashPassword(a[0])); break
    case 'compare': out(await comparePassword(a[0], a[1])); break
    case 'hmac': out(hmac(a[0])); break
    case 'deluxe': out(deluxeToken(a[0])); break
    case 'gencoupon': out(genCoupon(parseInt(a[0], 10))); break
    case 'coupon': { const r = discountFromCoupon(a[0]); out(r === null ? 'none' : r); break }
    case 'servekey': out(serveKey(a[0])); break
    case 'verify_suite': {
      const { privateKey, publicKey } = crypto.generateKeyPairSync('rsa', {
        modulusLength: 2048,
        publicKeyEncoding: { type: 'spki', format: 'pem' },
        privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
      })
      const good = jwt.sign({ data: { role: 'admin' } }, privateKey, { algorithm: 'RS256' })
      const none = Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' })).toString('base64url') + '.' +
        Buffer.from(JSON.stringify({ data: { role: 'admin' } })).toString('base64url') + '.'
      const hs = jwt.sign({ data: { role: 'admin' } }, publicKey, { algorithm: 'HS256' })
      out(JSON.stringify({
        good: verifyToken(good, publicKey),
        none: verifyToken(none, publicKey),
        hs: verifyToken(hs, publicKey)
      }))
      break
    }
    default: process.stderr.write('unknown op'); process.exit(2)
  }
}
main()
