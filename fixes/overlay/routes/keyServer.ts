// [РГР-13 FIX F2] keyServer віддає лише публічні ключі (.pub) — CWE-200.
import path from 'node:path'
import { type Request, type Response, type NextFunction } from 'express'
export function serveKeyFiles () {
  return ({ params }: Request, res: Response, next: NextFunction) => {
    const file = params.file
    if (file.includes('/') || file.includes('\\') || file.includes('..')) {
      res.status(403); next(new Error('File names cannot contain path separators!')); return
    }
    if (!file.endsWith('.pub')) {
      res.status(403); next(new Error('Only public (.pub) keys may be served!')); return
    }
    res.sendFile(path.resolve('encryptionkeys/', file))
  }
}
