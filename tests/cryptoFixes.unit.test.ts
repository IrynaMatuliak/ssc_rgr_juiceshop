/*
 * Регресійні тести для виправлень криптографічних недоліків (РГР, варіант 13).
 * Покласти у  juice-shop/test/server/cryptoFixes.unit.test.ts
 * Запуск:      npm run test:server
 *
 * Кожен блок ПАДАЄ на вразливому коді й ПРОХОДИТЬ на виправленому.
 */
// @ts-expect-error FIXME no typescript definitions for z85 :(
import z85 from 'z85'
import { describe, it, beforeEach, mock } from 'node:test'
import assert from 'node:assert/strict'
import * as security from '../../lib/insecurity'
import { serveKeyFiles } from '../../routes/keyServer'

// Відтворює utils.toMMMYY для поточної дати (місяць+2 цифри року)
const MMM = ['JAN', 'FEB', 'MAR', 'APR', 'MAY', 'JUN', 'JUL', 'AUG', 'SEP', 'OCT', 'NOV', 'DEC']
const currentMMMYY = () => {
  const d = new Date()
  return MMM[d.getMonth()] + String(d.getFullYear()).slice(-2)
}

void describe('РГР крипто-виправлення', () => {
  // --- Виправлення 1: MD5 -> scrypt ---
  void describe('hashPassword / comparePassword (замість MD5)', () => {
    void it('повертає не-MD5, солений і перевірюваний хеш', async () => {
      const h1 = await (security as any).hashPassword('P@ssw0rd!')
      const h2 = await (security as any).hashPassword('P@ssw0rd!')
      assert.notMatch(h1, /^[a-f0-9]{32}$/) // не 32-символьний MD5
      assert.notEqual(h1, h2)               // солений: виклики різні
      assert.equal(await (security as any).comparePassword('P@ssw0rd!', h1), true)
      assert.equal(await (security as any).comparePassword('wrong', h1), false)
    })
  })

  // --- Виправлення 2: приватний RSA-ключ із env ---
  void describe('getPrivateKey читає ключ з оточення', () => {
    void it('повертає значення JWT_PRIVATE_KEY', () => {
      process.env.JWT_PRIVATE_KEY = 'TEST_PRIVATE_KEY_VALUE'
      assert.equal((security as any).getPrivateKey(), 'TEST_PRIVATE_KEY_VALUE')
    })
  })

  // --- Виправлення 3: HMAC-секрет не захардкоджено ---
  void describe('hmac більше не використовує захардкоджений секрет', () => {
    const legacyDigest = 'd8130f20a48acefa2f90baa8a78d9176cb0531bee9a0732a5193d9672f9f82b4'
    void it("hmac('test') відрізняється від дайджесту старого секрету", () => {
      assert.notEqual(security.hmac('test'), legacyDigest)
    })
  })

  // --- Виправлення 4: keyServer віддає лише .pub ---
  void describe('serveKeyFiles віддає лише публічні ключі', () => {
    let req: any; let res: any; let next: any
    beforeEach(() => {
      req = { params: {} }
      res = { sendFile: mock.fn(), status: mock.fn() }
      next = mock.fn()
    })
    void it('відмовляє у видачі приватного файлу premium.key', () => {
      req.params.file = 'premium.key'
      serveKeyFiles()(req, res, next)
      assert.equal(res.sendFile.mock.calls.length, 0)
      assert.equal(next.mock.calls.length, 1)
      assert.ok(next.mock.calls[0].arguments[0] instanceof Error)
    })
    void it('віддає публічний ключ jwt.pub', () => {
      req.params.file = 'jwt.pub'
      serveKeyFiles()(req, res, next)
      assert.equal(res.sendFile.mock.calls.length, 1)
    })
  })

  // --- Виправлення 5: купон має бути підписаний HMAC ---
  void describe('купон підписується HMAC, підробка відхиляється', () => {
    void it('відхиляє купон, підроблений старим z85-способом', () => {
      const forged = z85.encode(currentMMMYY() + '-80') // як у вразливій версії
      assert.equal(security.discountFromCoupon(forged), undefined)
    })
    void it('приймає власний згенерований купон', () => {
      const coupon = security.generateCoupon(20)
      assert.equal(security.discountFromCoupon(coupon), 20)
    })
  })
})
