/* OWASP Juice Shop — routes/keyServer.ts (ОРИГІНАЛ, вразлива версія).
 * [F2] CWE-200 — віддає будь-який файл з encryptionkeys/, зокрема службові ключі. */
import path from 'node:path'
import { type Request, type Response, type NextFunction } from 'express'
export function serveKeyFiles () {
  return ({ params }: Request, res: Response, next: NextFunction) => {
    const file = params.file
    if (!file.includes('/')) {
      res.sendFile(path.resolve('encryptionkeys/', file))   // немає фільтра за розширенням
    } else {
      res.status(403)
      next(new Error('File names cannot contain forward slashes!'))
    }
  }
}
