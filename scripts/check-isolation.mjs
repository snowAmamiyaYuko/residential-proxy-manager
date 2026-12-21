import fs from 'node:fs'
import path from 'node:path'

const root = process.cwd()

const checks = [
  {
    files: [
      'src-tauri/tauri.conf.json',
      'src-tauri/tauri.windows.conf.json',
      'src-tauri/tauri.linux.conf.json',
      'src-tauri/tauri.macos.conf.json',
      'src-tauri/webview2.x64.json',
      'src-tauri/webview2.arm64.json',
      'src-tauri/webview2.x86.json',
    ],
    forbidden: [
      {
        pattern: /io\.github\.clash-verge-rev\.clash-verge-rev/,
        reason: 'upstream Clash Verge bundle identifier must not appear in isolated build config',
      },
      {
        pattern: /github\.com\/clash-verge-rev\/clash-verge-rev\/releases\/download\/updater/,
        reason: 'upstream updater endpoint must be removed in isolated build config',
      },
      {
        pattern: /clash-verge-service/,
        reason: 'upstream service binary must not be bundled in Phase-1 isolated Sidecar build',
      },
    ],
  },
  {
    files: ['src-tauri/Cargo.toml'],
    forbidden: [
      {
        pattern: /io\.github\.clash-verge-rev\.clash-verge-rev/,
        reason: 'upstream Clash Verge bundle identifier must not appear in Cargo.toml bundle metadata',
      },
    ],
  },
  {
    files: ['src-tauri/packages/windows/installer.nsi'],
    forbidden: [
      {
        pattern: /SimpleSC::\w+\s+"clash_verge_service"/,
        reason: 'NSIS installer must not inspect/stop/start/remove upstream clash_verge_service',
      },
      {
        pattern: /KillProcess(?:CurrentUser)?\s+"(?:clash-verge-service|verge-mihomo|clash-meta)/,
        reason: 'NSIS installer must not kill global upstream Clash Verge or Mihomo processes',
      },
      {
        pattern: /io\.github\.clash-verge-rev\.clash-verge-rev/,
        reason: 'NSIS installer must not touch upstream Clash Verge AppData',
      },
      {
        pattern: /DeleteReg(?:Key|Value)\s+\S+\s+[^\r\n]*"Clash Verge/,
        reason: 'NSIS installer must not delete upstream Clash Verge registry entries',
      },
      {
        pattern: /Clash Verge\.lnk|clash-verge\.lnk/,
        reason: 'NSIS installer must not delete upstream Clash Verge shortcuts',
      },
      {
        pattern: /netsh int tcp res/,
        reason: 'NSIS installer must not run global netsh TCP resets',
      },
    ],
  },
  {
    files: [
      'src-tauri/src/utils/init.rs',
      'src-tauri/src/utils/server.rs',
      'crates/clash-verge-subscription/src/deep_link.rs',
    ],
    forbidden: [
      {
        pattern: /Software\\\\Classes\\\\Clash/,
        reason: 'Windows deep link registration must not overwrite HKCU\\Software\\Classes\\Clash',
      },
      {
        pattern: /starts_with\("clash:"\)/,
        reason: 'Single-instance handler must forward isolated proxy-manager: scheme instead of clash:',
      },
      {
        pattern: /matches!\(link\.scheme\(\),\s*"clash"\s*\|\s*"clash-verge"\)/,
        reason: 'Subscription deep-link decoder must only handle isolated proxy-manager schemes',
      },
    ],
  },
  {
    files: [
      'src-tauri/src/core/service.rs',
      'src-tauri/src/core/runstate/env.rs',
      'src-tauri/src/core/manager/lifecycle.rs',
      'src-tauri/src/core/manager/state.rs',
      'src-tauri/src/utils/dirs.rs',
      'scripts/prebuild.mjs',
    ],
    required: [
      {
        pattern: /ISOLATED_SIDECAR_ONLY/,
        reason: 'Phase-1 isolated Sidecar-only guard must remain active',
      },
    ],
  },
  {
    files: ['src-tauri/src/core/sysopt.rs'],
    required: [
      {
        pattern: /should_clear_owned_os_proxy/,
        reason: 'Native Sysopt must guard OS proxy/PAC writes with ownership verification (R-P0-01)',
      },
    ],
  },
  {
    files: ['src-tauri/src/lib.rs'],
    forbidden: [
      {
        pattern: /all\(debug_assertions,\s*windows\)[\s\S]{0,160}register_all\(\)/,
        reason: 'Windows debug builds must not call deep_link().register_all() and overwrite release scheme (R-P2-02)',
      },
    ],
  },
]

const violations = []

for (const group of checks) {
  for (const rel of group.files) {
    const abs = path.join(root, rel)
    if (!fs.existsSync(abs)) {
      violations.push(`${rel}: file not found`)
      continue
    }
    const content = fs.readFileSync(abs, 'utf8')
    for (const rule of group.forbidden || []) {
      const m = content.match(rule.pattern)
      if (m) {
        violations.push(`${rel}: ${rule.reason} (matched: ${m[0]})`)
      }
    }
    for (const rule of group.required || []) {
      if (!rule.pattern.test(content)) {
        violations.push(`${rel}: ${rule.reason}`)
      }
    }
  }
}

if (violations.length > 0) {
  console.error('Isolation guard FAILED:')
  for (const v of violations) console.error(`  - ${v}`)
  process.exit(1)
}

console.log('Isolation guard PASSED (0 violations).')
