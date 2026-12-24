'use strict'

const fs = require('node:fs')
const path = require('node:path')

const MAX_PROVIDER_BYTES = 4 * 1024 * 1024

function makeProviderError(code, providerName, message) {
  const err = new Error(message)
  err.code = code
  err.providerName = providerName
  return err
}

/**
 * Validates that a proxy-provider `path` is a strict relative path with NO
 * parent traversal, absolute root, drive letter, UNC share, or device prefix.
 */
function validateProviderRelativePath(rawPath, providerName) {
  if (typeof rawPath !== 'string') {
    throw makeProviderError(
      'PROVIDER_PATH_INVALID',
      providerName,
      `Provider "${providerName}" is missing a valid relative file path.`,
    )
  }
  const trimmed = rawPath.trim()
  if (!trimmed || /[\0\r\n]/.test(trimmed)) {
    throw makeProviderError(
      'PROVIDER_PATH_INVALID',
      providerName,
      `Provider "${providerName}" path is empty or contains illegal characters.`,
    )
  }
  // Reject UNC shares (`\\server\share`, `//server/share`), Windows device paths (`\\?\`),
  // POSIX absolute (`/etc/passwd`), and Windows drive-prefixed paths (`C:\...`, `C:foo`).
  if (
    trimmed.startsWith('/') ||
    trimmed.startsWith('\\') ||
    /^[a-zA-Z]:/.test(trimmed)
  ) {
    throw makeProviderError(
      'PROVIDER_PATH_INVALID',
      providerName,
      `Provider "${providerName}" must use a relative path inside the trusted profile directory.`,
    )
  }
  const normalized = trimmed.replace(/\\/g, '/')
  const segments = normalized.split('/').filter((seg) => seg.length > 0)
  const cleanSegments = []
  for (const seg of segments) {
    if (seg === '.') continue
    if (seg === '..' || /^[a-zA-Z]:/.test(seg)) {
      throw makeProviderError(
        'PROVIDER_PATH_ESCAPE',
        providerName,
        `Provider "${providerName}" path attempts to escape the trusted directory.`,
      )
    }
    cleanSegments.push(seg)
  }
  if (cleanSegments.length === 0) {
    throw makeProviderError(
      'PROVIDER_PATH_INVALID',
      providerName,
      `Provider "${providerName}" path does not reference a file.`,
    )
  }
  return cleanSegments.join('/')
}

/**
 * Verifies that `realTarget` is strictly inside `realRoot` without relying on
 * naive string-prefix checks (which would misclassify sibling prefix folders
 * such as `root-evil/`).
 */
function isRealPathInsideRoot(realRoot, realTarget) {
  const normRoot =
    process.platform === 'win32' ? realRoot.toLowerCase() : realRoot
  const normTarget =
    process.platform === 'win32' ? realTarget.toLowerCase() : realTarget
  const rootParsed = path.parse(normRoot)
  const targetParsed = path.parse(normTarget)
  if (rootParsed.root !== targetParsed.root) return false
  const rel = path.relative(normRoot, normTarget)
  if (!rel || rel === '.' || rel === '..') return false
  if (rel.startsWith(`..${path.sep}`) || rel.startsWith('../')) return false
  if (path.isAbsolute(rel)) return false
  return true
}

/**
 * Loads a single provider YAML file strictly inside `trustedRootDir`:
 * - Relative paths only (rejects `..`, drive letters, UNC shares, absolute paths).
 * - Resolves realpath on both root and target (defeats symlinks and Windows junctions).
 * - Verifies regular file (`isFile()`), size cap (`maxBytes`), and valid proxy-provider YAML.
 * - Fails closed on missing, unreadable, out-of-bounds, oversized, or malformed files
 *   without leaking host absolute paths or credentials.
 */
function loadSingleTrustedProviderFile({
  providerName,
  relativePath,
  trustedRootDir,
  composerLib,
  maxBytes = MAX_PROVIDER_BYTES,
}) {
  const cleanRel = validateProviderRelativePath(relativePath, providerName)
  let realRoot
  try {
    realRoot = fs.realpathSync(trustedRootDir)
    const rootStat = fs.statSync(realRoot)
    if (!rootStat.isDirectory()) {
      throw new Error('Trusted root is not a directory')
    }
  } catch {
    throw makeProviderError(
      'PROVIDER_ROOT_UNAVAILABLE',
      providerName,
      `Trusted directory for provider "${providerName}" is unavailable.`,
    )
  }

  const candidatePath = path.resolve(realRoot, cleanRel)
  if (!isRealPathInsideRoot(realRoot, candidatePath)) {
    throw makeProviderError(
      'PROVIDER_PATH_ESCAPE',
      providerName,
      `Provider "${providerName}" resolves outside the trusted directory.`,
    )
  }

  let realTarget
  try {
    realTarget = fs.realpathSync(candidatePath)
  } catch (err) {
    if (err?.code === 'ENOENT' || err?.code === 'ENOTDIR') {
      throw makeProviderError(
        'PROVIDER_FILE_MISSING',
        providerName,
        `Provider "${providerName}" file was not found inside the trusted directory.`,
      )
    }
    if (err?.code === 'EACCES' || err?.code === 'EPERM') {
      throw makeProviderError(
        'PROVIDER_FILE_FORBIDDEN',
        providerName,
        `Provider "${providerName}" file could not be read due to permissions.`,
      )
    }
    throw makeProviderError(
      'PROVIDER_FILE_UNREADABLE',
      providerName,
      `Provider "${providerName}" file could not be resolved.`,
    )
  }

  if (!isRealPathInsideRoot(realRoot, realTarget)) {
    throw makeProviderError(
      'PROVIDER_PATH_ESCAPE',
      providerName,
      `Provider "${providerName}" symlink or junction points outside the trusted directory.`,
    )
  }

  let stat
  try {
    stat = fs.statSync(realTarget)
  } catch (err) {
    if (err?.code === 'EACCES' || err?.code === 'EPERM') {
      throw makeProviderError(
        'PROVIDER_FILE_FORBIDDEN',
        providerName,
        `Provider "${providerName}" file could not be accessed due to permissions.`,
      )
    }
    throw makeProviderError(
      'PROVIDER_FILE_UNREADABLE',
      providerName,
      `Provider "${providerName}" file metadata could not be read.`,
    )
  }

  if (!stat.isFile()) {
    throw makeProviderError(
      'PROVIDER_FILE_NOT_REGULAR',
      providerName,
      `Provider "${providerName}" target is not a regular file.`,
    )
  }
  if (stat.size > maxBytes) {
    throw makeProviderError(
      'PROVIDER_FILE_TOO_LARGE',
      providerName,
      `Provider "${providerName}" file exceeds the maximum allowed size (${maxBytes} bytes).`,
    )
  }

  let text
  try {
    text = fs.readFileSync(realTarget, 'utf8')
  } catch (err) {
    if (err?.code === 'EACCES' || err?.code === 'EPERM') {
      throw makeProviderError(
        'PROVIDER_FILE_FORBIDDEN',
        providerName,
        `Provider "${providerName}" file could not be read due to permissions.`,
      )
    }
    throw makeProviderError(
      'PROVIDER_FILE_UNREADABLE',
      providerName,
      `Provider "${providerName}" file could not be read.`,
    )
  }

  try {
    return composerLib.parseProviderNodesYaml(text)
  } catch {
    throw makeProviderError(
      'PROVIDER_YAML_INVALID',
      providerName,
      `Provider "${providerName}" does not contain a valid proxy-provider YAML list.`,
    )
  }
}

/**
 * Resolves all trusted File Providers declared in `parsedProfile['proxy-providers']`.
 * - Every `type: 'file'` provider MUST exist and pass all boundary/size/YAML checks
 *   (fail-closed; never silently produces a partial config).
 * - For `type: 'http'` providers with a local `path`: validates path boundary strictly
 *   (rejecting escapes/symlinks/oversized/invalid files), while allowing a not-yet-cached
 *   missing `http` cache file to be skipped cleanly.
 */
function loadTrustedFileProviders({
  parsedProfile,
  trustedRootDir,
  composerLib,
  maxBytes = MAX_PROVIDER_BYTES,
}) {
  const providerNodes = {}
  const providers = parsedProfile?.['proxy-providers']
  if (!providers || typeof providers !== 'object' || Array.isArray(providers)) {
    return { providerNodes }
  }

  for (const [providerName, provider] of Object.entries(providers)) {
    if (!provider || typeof provider !== 'object' || Array.isArray(provider)) {
      continue
    }
    const kind =
      typeof provider.type === 'string' ? provider.type.toLowerCase() : ''
    if (kind === 'file') {
      providerNodes[providerName] = loadSingleTrustedProviderFile({
        providerName,
        relativePath: provider.path,
        trustedRootDir,
        composerLib,
        maxBytes,
      })
    } else if (kind === 'http' && typeof provider.path === 'string' && provider.path.trim()) {
      try {
        providerNodes[providerName] = loadSingleTrustedProviderFile({
          providerName,
          relativePath: provider.path,
          trustedRootDir,
          composerLib,
          maxBytes,
        })
      } catch (err) {
        if (err?.code === 'PROVIDER_FILE_MISSING') {
          // Remote HTTP provider may not have been fetched into local cache yet.
          continue
        }
        throw err
      }
    }
  }

  return { providerNodes }
}

module.exports = {
  MAX_PROVIDER_BYTES,
  validateProviderRelativePath,
  isRealPathInsideRoot,
  loadSingleTrustedProviderFile,
  loadTrustedFileProviders,
}
