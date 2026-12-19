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
  return JSON.parse(raw)
}

function setSystemProxy(enable, hostPort, bypass = DEFAULT_BYPASS) {
  if (enable) {
    runPs(['-Action', 'enable', '-Server', hostPort, '-Bypass', bypass])
  } else {
    runPs(['-Action', 'disable'])
  }
}

function restoreSystemProxy(snapshot) {
  if (!snapshot) return
  try {
    if (!snapshot.enable) {
      runPs(['-Action', 'disable'])
    } else {
      runPs([
        '-Action',
        'restore',
        '-Server',
        snapshot.server || '__KEEP__',
        '-Bypass',
        snapshot.bypass || '__KEEP__',
      ])
    }
  } catch {}
}

module.exports = {
  DEFAULT_BYPASS,
  getSystemProxy,
  setSystemProxy,
  restoreSystemProxy,
}
