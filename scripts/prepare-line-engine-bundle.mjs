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
  fs.copyFileSync(srcAbs, path.join(DEST, dstName))
}

console.log(
  `[prepare-line-engine-bundle] staged ${FILES.length} files into ${path.relative(ROOT, DEST)}`,
)
