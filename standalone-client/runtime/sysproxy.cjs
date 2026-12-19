'use strict'

const path = require('node:path')
const { execFileSync } = require('node:child_process')

const PS_FILE = path.join(__dirname, 'sysproxy.ps1')

const DEFAULT_BYPASS =
  'localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;<local>'

function runPs(args) {
  return execFileSync(
    'powershell.exe',
    [
      '-NoProfile',
      '-NonInteractive',
      '-ExecutionPolicy',
      'Bypass',
      '-File',
      PS_FILE,
      ...args,
    ],
    { windowsHide: true, encoding: 'utf8' },
  ).trim()
}

function getSystemProxy() {
  const raw = runPs(['-Action', 'get'])
  const parsed = JSON.parse(raw)
  return {
    enable: Boolean(parsed.enable),
    server: typeof parsed.server === 'string' ? parsed.server : '',
    bypass: typeof parsed.bypass === 'string' ? parsed.bypass : '',
    hasServer:
      typeof parsed.hasServer === 'boolean'
        ? parsed.hasServer
        : Boolean(parsed.server),
    hasBypass:
      typeof parsed.hasBypass === 'boolean'
        ? parsed.hasBypass
        : Boolean(parsed.bypass),
  }
}

function setSystemProxy(enable, hostPort, bypass = DEFAULT_BYPASS) {
  if (enable) {
    runPs(['-Action', 'enable', '-Server', hostPort, '-Bypass', bypass])
  } else {
    runPs(['-Action', 'disable'])
  }
}

/**
 * Restores a previously captured Windows system proxy snapshot.
 * If `expectedServer` is provided, verifies that the current ProxyServer still
 * belongs to this client before touching the registry so another application's
 * takeover during the session is never overwritten.
 */
function restoreSystemProxy(snapshot, options = {}) {
  if (!snapshot) {
    return { ok: true, restored: false, skippedReason: 'no_snapshot' }
  }
  const { expectedServer, logger } = options
  try {
    if (expectedServer) {
      const current = getSystemProxy()
      if (current.server !== expectedServer) {
        const msg = `Skipped system proxy restore because ProxyServer changed externally (expected ${expectedServer}, actual ${current.server || '<empty>'})`
        logger?.('WARN', msg)
        return {
          ok: true,
          restored: false,
          skippedReason: 'external_takeover',
        }
      }
    }
    const args = ['-Action', 'restore', '-Enable', snapshot.enable ? '1' : '0']
    if (snapshot.hasServer === false) {
      args.push('-ClearServer')
    } else {
      args.push('-Server', snapshot.server ?? '')
    }
    if (snapshot.hasBypass === false) {
      args.push('-ClearBypass')
    } else {
      args.push('-Bypass', snapshot.bypass ?? '')
    }
    runPs(args)
    return { ok: true, restored: true }
  } catch (err) {
    const error = err?.message || String(err)
    logger?.('ERROR', `Failed to restore system proxy: ${error}`)
    return { ok: false, restored: false, error }
  }
}

module.exports = {
  DEFAULT_BYPASS,
  getSystemProxy,
  setSystemProxy,
  restoreSystemProxy,
}
