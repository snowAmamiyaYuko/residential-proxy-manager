#Requires -Version 7.2
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidatePattern('\A[A-Za-z][A-Za-z0-9._ -]{0,62}\z')]
    [string]$Agent,
    [Parameter(Mandatory)][ValidatePattern('\A[a-z][a-z0-9-]*(?:\([a-zA-Z0-9._/-]+\))?!?: \S[^\r\n]*\z')]
    [string]$Message,
    [Parameter(Mandatory)][string[]]$Paths
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$gitArgs = @('-C', $root, '--literal-pathspecs')
$name = $Agent.Trim()
$email = ($name.ToLowerInvariant() -replace '[^a-z0-9]+', '-').TrimEnd('-') + '@ai.invalid'

# Commit --only reads the working files. Never fold unstaged edits into the selected changes.
$files = [Collections.Generic.List[string]]::new()
foreach ($path in $Paths) {
    $file = $path.Replace('\', '/')
    if (!$file.Trim() -or $file -match '^/|:|(^|/)(\.{1,2}|\.git|state|node_modules|dist|dist-ssr|target)(/|$)|(^|/)\.env($|\.)|\.(ovpn|key|p12|pfx|pem)$' -or
        (Test-Path -LiteralPath (Join-Path $root $file) -PathType Container)) {
        throw "Use an explicit repository-relative source file: $file"
    }
    git @gitArgs diff --cached --quiet -- $file
    if ($LASTEXITCODE -ne 1) { throw "Stage and review the intended change first: $file" }
    git @gitArgs diff --quiet -- $file
    if ($LASTEXITCODE -ne 0) { throw "Unstaged edits or an unreadable path: $file" }
    $files.Add($file)
}
if (!$files) { throw 'No files selected.' }
git @gitArgs diff --cached --check -- @files
if ($LASTEXITCODE -ne 0) { throw 'Fix staged diff errors before committing.' }

# Git identity is scoped to this invocation, including when the caller has set GIT_* overrides.
$identity = @{
    GIT_AUTHOR_NAME = $name
    GIT_AUTHOR_EMAIL = $email
    GIT_COMMITTER_NAME = $name
    GIT_COMMITTER_EMAIL = $email
}
$previous = @{}
try {
    foreach ($key in $identity.Keys) {
        $previous[$key] = [Environment]::GetEnvironmentVariable($key, 'Process')
        [Environment]::SetEnvironmentVariable($key, $identity[$key], 'Process')
    }
    git @gitArgs commit --only -m $Message -m "AI-Agent: $name" -- @files
    if ($LASTEXITCODE -ne 0) { throw 'Git commit failed. Check the index and working tree.' }
} finally {
    foreach ($key in $previous.Keys) {
        if ($null -eq $previous[$key]) {
            Remove-Item -LiteralPath "Env:\$key" -ErrorAction SilentlyContinue
        } else {
            [Environment]::SetEnvironmentVariable($key, $previous[$key], 'Process')
        }
    }
}
