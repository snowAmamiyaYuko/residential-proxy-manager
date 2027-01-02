import fs from 'node:fs'
import path from 'node:path'

const ROOT = process.cwd()
const DEST = path.join(ROOT, 'src-tauri', 'resources', 'line-engine')

const FILES = [
  ['standalone-client/runtime/native-engine-host.cjs', 'native-engine-host.cjs'],
  ['standalone-client/runtime/line-engine.cjs', 'line-engine.cjs'],
  ['standalone-client/runtime/profile-publisher.cjs', 'profile-publisher.cjs'],
  ['standalone-client/runtime/ovpn-feed.cjs', 'ovpn-feed.cjs'],
  ['standalone-client/runtime/provider-loader.cjs', 'provider-loader.cjs'],
  ['standalone-client/runtime/proxy-chain.cjs', 'proxy-chain.cjs'],
  ['standalone-client/runtime/protection-guard.cjs', 'protection-guard.cjs'],
  ['standalone-client/runtime/runtime-mutex.cjs', 'runtime-mutex.cjs'],
  ['node_modules/js-yaml/dist/js-yaml.mjs', 'js-yaml.mjs'],
  ['src/services/profile-composer.ts', 'profile-composer.ts'],
  ['src/services/quality-library.ts', 'quality-library.ts'],
]

fs.rmSync(DEST, { recursive: true, force: true })
fs.mkdirSync(DEST, { recursive: true })

for (const [srcRel, dstName] of FILES) {
  const srcAbs = path.join(ROOT, srcRel)
  if (!fs.existsSync(srcAbs)) {
    throw new Error(`Missing line-engine bundle file: ${srcRel}`)
  }
  const dstAbs = path.join(DEST, dstName)
  if (dstName === 'profile-composer.ts') {
    const raw = fs.readFileSync(srcAbs, 'utf8')
    const rewritten = raw.replace(
      /(from\s+)(['"])js-yaml\2/g,
      "$1'./js-yaml.mjs'",
    )
    if (rewritten === raw) {
      throw new Error(
        'Expected js-yaml import in profile-composer.ts to rewrite to ./js-yaml.mjs',
      )
    }
    fs.writeFileSync(dstAbs, rewritten, 'utf8')
  } else {
    fs.copyFileSync(srcAbs, dstAbs)
  }
}

// Guard against accidental bare third-party imports in staged runtime files
// so the bundle always runs outside the repo without parent node_modules (N1).
const BARE_IMPORT_RE =
  /(?:^|\n)\s*import\s+(?!type\b)[\s\S]*?\sfrom\s+['"]([^'"./][^'"]*)['"]/g
const BARE_REQUIRE_RE = /require\(\s*['"]([^'"./][^'"]*)['"]\s*\)/g
for (const [, dstName] of FILES) {
  if (dstName === 'js-yaml.mjs') continue
  const text = fs.readFileSync(path.join(DEST, dstName), 'utf8')
  for (const re of [BARE_IMPORT_RE, BARE_REQUIRE_RE]) {
    re.lastIndex = 0
    let match
    while ((match = re.exec(text))) {
      const spec = match[1]
      if (!spec.startsWith('node:')) {
        throw new Error(
          `Bundled file ${dstName} contains non-local dependency "${spec}"`,
        )
      }
    }
  }
}

console.log(
  `[prepare-line-engine-bundle] staged ${FILES.length} self-contained files into ${path.relative(ROOT, DEST)}`,
)
