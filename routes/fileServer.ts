/*
 * Copyright (c) 2014-2024 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import path = require('path')
import { type Request, type Response, type NextFunction } from 'express'

import * as utils from '../lib/utils'

// [SECURITY FIX - Sensitive Data Exposure]
// The original handler served ANY *.md/*.pdf from the /ftp folder (exposing the
// confidential acquisitions.md), truncated poison null bytes so that *.bak backups
// could be grabbed via e.g. `coupons_2013.md.bak%00.md`, and even hard-allowed the
// `incident-support.kdbx` key vault. This version serves ONLY an explicit allowlist
// of genuinely-public files, and rejects path separators and (encoded) null bytes
// outright instead of truncating them.
const PUBLIC_FILES = new Set(['legal.md'])

module.exports = function servePublicFiles () {
  return ({ params }: Request, res: Response, next: NextFunction) => {
    const file = params.file

    if (file.includes('/') || file.includes('\\') || file.includes('%00') || file.includes('\u0000')) {
      res.status(403)
      next(new Error('Illegal file name'))
      return
    }
    verify(file, res, next)
  }

  function verify (file: string, res: Response, next: NextFunction) {
    const name = file.toLowerCase()
    if (isAllowlistedPublicFile(name)) {
      res.sendFile(path.resolve('ftp/', file))
    } else {
      res.status(403)
      next(new Error('Access to this file is not allowed'))
    }
  }

  function isAllowlistedPublicFile (name: string) {
    return (utils.endsWith(name, '.md') || utils.endsWith(name, '.pdf')) && PUBLIC_FILES.has(name)
  }
}
