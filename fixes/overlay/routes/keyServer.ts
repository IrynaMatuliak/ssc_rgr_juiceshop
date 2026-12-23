/*
 * Copyright (c) 2014-2023 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import path = require('path')
import { Request, Response, NextFunction } from 'express'

// [РГР-13 FIX F2] віддавати лише публічні ключі (.pub), блокувати обхід шляху
module.exports = function serveKeyFiles () {
  return ({ params }: Request, res: Response, next: NextFunction) => {
    const file = params.file

    if (file.includes('/') || file.includes('\\') || file.includes('..')) {
      res.status(403)
      next(new Error('File names cannot contain path separators!'))
      return
    }
    if (!file.endsWith('.pub')) {
      res.status(403)
      next(new Error('Only public (.pub) key files may be served!'))
      return
    }
    res.sendFile(path.resolve('encryptionkeys/', file))
  }
}
