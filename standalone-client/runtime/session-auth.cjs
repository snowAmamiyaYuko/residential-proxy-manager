'use strict'

const crypto = require('node:crypto')

const SESSION_COOKIE_NAME = 'vfc_session'
const SESSION_HEADER_NAME = 'x-vfc-session'
const BOOTSTRAP_TTL_MS = 60_000
const DEFAULT_MAX_BODY_BYTES = 512 * 1024
const LARGE_BODY_MAX_BYTES = 4 * 1024 * 1024

function timingSafeEqualStr(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false
  const bufA = Buffer.from(a, 'utf8')
  const bufB = Buffer.from(b, 'utf8')
  if (bufA.length !== bufB.length) return false
  return crypto.timingSafeEqual(bufA, bufB)
}

function parseCookies(cookieHeader) {
  const map = new Map()
  if (typeof cookieHeader !== 'string' || !cookieHeader) return map
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=')
    if (idx <= 0) continue
    const k = part.slice(0, idx).trim()
    const v = part.slice(idx + 1).trim()
    if (k) map.set(k, v)
  }
  return map
}

/**
 * Local HTTP bridge session authentication for standalone Edge/Chrome `--app` mode.
 *
 * Security boundary (R-P1-01):
 * - Defends against cross-origin browser pages, CSRF, DNS rebinding, and
 *   unauthenticated local HTTP clients by combining strict Host/Origin/
 *   Sec-Fetch-Site checks, a single-use 60s bootstrap nonce exchanged for an
 *   `HttpOnly; SameSite=Strict` cookie, and an in-memory per-session
 *   `X-Vfc-Session` header on API calls.
 * - `/__window_alive` (EventSource) and `/__desktop_bridge.js` (<script>) rely
 *   on the `HttpOnly; SameSite=Strict` cookie + Host + Sec-Fetch-Site because
 *   browser EventSource/script tags cannot attach custom headers.
 * - Because `--app=<bootstrapUrl>` passes the one-time bootstrap URL via process
 *   arguments, same-OS-user malicious process isolation is explicitly out of
 *   scope for standalone HTTP mode and belongs to the native Tauri IPC host.
 */
function createSessionAuth(uiPort) {
  const expectedHost = `127.0.0.1:${uiPort}`
  const expectedOrigin = `http://${expectedHost}`
  const bootstrapNonce = crypto.randomBytes(32).toString('hex')
  const sessionToken = crypto.randomBytes(32).toString('hex')
  const csrfToken = crypto.randomBytes(32).toString('hex')
  const createdAt = Date.now()
  let bootstrapRedeemed = false
  let revoked = false

  function isValidHost(req) {
    const host = String(req.headers.host || '').trim().toLowerCase()
    return host === expectedHost
  }

  function isValidOrigin(req, requireExplicitOrigin = false) {
    const origin = req.headers.origin
    const secFetchSite = String(req.headers['sec-fetch-site'] || '')
      .trim()
      .toLowerCase()
    if (
      secFetchSite &&
      secFetchSite !== 'same-origin' &&
      secFetchSite !== 'none'
    ) {
      return false
    }
    if (origin !== undefined) {
      return String(origin).trim().toLowerCase() === expectedOrigin
    }
    const referer = req.headers.referer
    if (referer !== undefined) {
      try {
        const refOrigin = new URL(String(referer)).origin.toLowerCase()
        if (refOrigin !== expectedOrigin) return false
      } catch {
        return false
      }
    }
    return !requireExplicitOrigin
  }

  function hasValidSessionCookie(req) {
    if (revoked) return false
    const cookies = parseCookies(req.headers.cookie)
    const token = cookies.get(SESSION_COOKIE_NAME)
    return timingSafeEqualStr(token, sessionToken)
  }

  function hasValidCsrfHeader(req) {
    if (revoked) return false
    const provided = req.headers[SESSION_HEADER_NAME]
    return typeof provided === 'string' && timingSafeEqualStr(provided, csrfToken)
  }

  function redeemBootstrap(req, res, candidateNonce) {
    if (revoked) {
      res.writeHead(403, { 'Content-Type': 'text/plain; charset=utf-8' })
      res.end('Session revoked')
      return false
    }
    if (!isValidHost(req)) {
      res.writeHead(403, { 'Content-Type': 'text/plain; charset=utf-8' })
      res.end('Forbidden host')
      return false
    }
    if (
      bootstrapRedeemed ||
      Date.now() - createdAt > BOOTSTRAP_TTL_MS ||
      !timingSafeEqualStr(candidateNonce, bootstrapNonce)
    ) {
      res.writeHead(403, { 'Content-Type': 'text/plain; charset=utf-8' })
      res.end('Invalid or expired bootstrap token')
      return false
    }
    bootstrapRedeemed = true
    res.writeHead(302, {
      Location: '/',
      'Set-Cookie': `${SESSION_COOKIE_NAME}=${sessionToken}; HttpOnly; SameSite=Strict; Path=/`,
      'Cache-Control': 'no-store',
    })
    res.end()
    return true
  }

  function assertAuthorized(req, { requireCsrf = true } = {}) {
    if (revoked) {
      const err = new Error('Session revoked')
      err.statusCode = 401
      throw err
    }
    if (!isValidHost(req)) {
      const err = new Error('Forbidden Host header')
      err.statusCode = 403
      throw err
    }
    if (!isValidOrigin(req, false)) {
      const err = new Error('Forbidden Origin or Sec-Fetch-Site')
      err.statusCode = 403
      throw err
    }
    if (!hasValidSessionCookie(req)) {
      const err = new Error('Unauthorized: missing or invalid session cookie')
      err.statusCode = 401
      throw err
    }
    if (requireCsrf && !hasValidCsrfHeader(req)) {
      const err = new Error('Forbidden: missing or invalid session header')
      err.statusCode = 403
      throw err
    }
  }

  function revoke() {
    revoked = true
  }

  return {
    bootstrapPath: `/__bootstrap/${bootstrapNonce}`,
    expectedHost,
    expectedOrigin,
    sessionHeaderName: SESSION_HEADER_NAME,
    getCsrfToken: () => (revoked ? '' : csrfToken),
    isValidHost,
    isValidOrigin,
    hasValidSessionCookie,
    redeemBootstrap,
    assertAuthorized,
    revoke,
  }
}

async function readJsonBody(req, maxBytes = DEFAULT_MAX_BODY_BYTES) {
  const chunks = []
  let total = 0
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)
    total += buf.length
    if (total > maxBytes) {
      const err = new Error(`Request body exceeds ${maxBytes} bytes limit`)
      err.statusCode = 413
      throw err
    }
    chunks.push(buf)
  }
  const raw = Buffer.concat(chunks).toString('utf8').trim()
  if (!raw) return {}
  try {
    const parsed = JSON.parse(raw)
    if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
      const err = new Error('JSON body must be an object')
      err.statusCode = 400
      throw err
    }
    return parsed
  } catch (err) {
    if (err.statusCode) throw err
    const bad = new Error('Malformed JSON body')
    bad.statusCode = 400
    throw bad
  }
}

function sanitizeRuntimeConfigForClient(cfg, options = {}) {
  if (!cfg || typeof cfg !== 'object') return null
  const proxies = Array.isArray(cfg.proxies)
    ? cfg.proxies
        .filter((p) => p && typeof p === 'object' && typeof p.name === 'string')
        .map((p) => {
          const safe = {
            name: p.name,
            type: p.type,
            server: p.server,
            port: p.port,
          }
          if (typeof p['dialer-proxy'] === 'string' && p['dialer-proxy']) {
            safe['dialer-proxy'] = p['dialer-proxy']
          }
          if (typeof p.udp === 'boolean') safe.udp = p.udp
          if (typeof p.proto === 'string') safe.proto = p.proto
          if (typeof p.tls === 'boolean') safe.tls = p.tls
          return safe
        })
    : []
  const proxyGroups = Array.isArray(cfg['proxy-groups'])
    ? cfg['proxy-groups']
        .filter((g) => g && typeof g === 'object' && typeof g.name === 'string')
        .map((g) => ({
          name: g.name,
          type: g.type,
          proxies: Array.isArray(g.proxies) ? [...g.proxies] : [],
          ...(g.url ? { url: g.url } : {}),
          ...(g.interval ? { interval: g.interval } : {}),
          ...(g['include-all'] ? { 'include-all': true } : {}),
          ...(Array.isArray(g.use) ? { use: [...g.use] } : {}),
        }))
    : []
  const safeCfg = {
    mode: cfg.mode || 'rule',
    'mixed-port': cfg['mixed-port'] ?? 0,
    port: cfg.port ?? 0,
    'socks-port': cfg['socks-port'] ?? 0,
    'allow-lan': Boolean(cfg['allow-lan']),
    'bind-address': cfg['bind-address'] || '127.0.0.1',
    'log-level': cfg['log-level'] || 'info',
    ipv6: Boolean(cfg.ipv6),
    'unified-delay': Boolean(cfg['unified-delay']),
    'tcp-concurrent': Boolean(cfg['tcp-concurrent']),
    proxies,
    'proxy-groups': proxyGroups,
    rules: Array.isArray(cfg.rules) ? [...cfg.rules] : [],
  }
  if (Array.isArray(options?.attachedExitNames)) {
    safeCfg.attachedExitNames = [
      ...new Set(
        options.attachedExitNames.filter(
          (name) => typeof name === 'string' && name.length > 0,
        ),
      ),
    ]
  }
  if (Array.isArray(options?.confirmedFrontNames)) {
    safeCfg.confirmedFrontNames = [
      ...new Set(
        options.confirmedFrontNames.filter(
          (name) => typeof name === 'string' && name.length > 0,
        ),
      ),
    ]
  }
  if (
    typeof options?.composedTargetGroup === 'string' &&
    options.composedTargetGroup
  ) {
    safeCfg.composedTargetGroup = options.composedTargetGroup
  }
  if (
    typeof options?.composedCatchAllGroup === 'string' &&
    options.composedCatchAllGroup
  ) {
    safeCfg.composedCatchAllGroup = options.composedCatchAllGroup
  }
  if (cfg.tun && typeof cfg.tun === 'object') {
    safeCfg.tun = {
      enable: Boolean(cfg.tun.enable),
      stack: cfg.tun.stack || 'gvisor',
    }
  }
  if (cfg.dns && typeof cfg.dns === 'object') {
    safeCfg.dns = {
      enable: Boolean(cfg.dns.enable),
      'enhanced-mode': cfg.dns['enhanced-mode'] || 'fake-ip',
    }
  }
  return safeCfg
}

module.exports = {
  SESSION_COOKIE_NAME,
  SESSION_HEADER_NAME,
  DEFAULT_MAX_BODY_BYTES,
  LARGE_BODY_MAX_BYTES,
  createSessionAuth,
  readJsonBody,
  sanitizeRuntimeConfigForClient,
}
