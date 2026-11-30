<#
Builds the Windows edition's installer:
    windows\build\FirewallaDashboard-Setup-<version>.exe

    powershell -ExecutionPolicy Bypass -File windows\build.ps1 -Version 1.5

What it does, in order:
  1. empties windows\build\ (its download cache, windows\build\cache, is kept)
  2. downloads the pinned Python (the official embeddable package), WinSW
     (the service wrapper) and pip into the cache, each checked against its
     SHA-256 below: a file that doesn't match stops the build
  3. puts together windows\build\stage, the folder the installer installs:
       python\                 the embeddable Python, with three names (below)
       packages\dashboard\     requirements.txt's packages
       packages\worker\        claude-worker\requirements.txt's packages
       app\ router\ claude-worker\ windows\   the program (only files that
                               git tracks: never config, data or logs)
       service\                WinSW and its settings
       LICENSE  NOTICES.md
  4. runs Inno Setup's compiler (ISCC.exe) on windows\installer.iss, if
     Inno Setup 6 is installed; without it, it stops after step 3 and says so.

The two packages folders: the dashboard and its Claude worker pin
different versions of pydantic, so they can't share one folder. The
embeddable Python takes its module folders only from a ._pth file next to
it (it ignores PYTHONPATH), so the one Python has three names, each with
its own ._pth:
  python.exe            runs windows\launcher.py: the standard library only
  firewalla-web.exe     the web server: also packages\dashboard
  firewalla-worker.exe  the Claude worker: also packages\worker
(the two are copies of python.exe; the service tells the launcher their
names). pip runs in this same Python, so every package is chosen for
exactly the Python it runs in (Windows, 64-bit, 3.12), as ready-made
wheels only: nothing is compiled.

Needs: Windows PowerShell 5.1 or PowerShell 7, git, an internet connection
(python.org, github.com, pypi.org). No administrator rights.
#>
param(
    # The version the installer shows and is named after: 1.5 or v1.5.
    [Parameter(Mandatory = $true)][string]$Version
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'   # Invoke-WebRequest is many times faster without its progress bar
Set-StrictMode -Version 3.0

# ---------- pinned downloads: change a version only together with its SHA-256 ----------

# Python 3.12.10 is the last 3.12 with ready-made Windows files (later 3.12
# releases are source only). SHA-256 as python.org publishes it (the .spdx.json
# next to the download).
$PythonVersion = '3.12.10'
$PythonUrl = "https://www.python.org/ftp/python/$PythonVersion/python-$PythonVersion-embed-amd64.zip"
$PythonSha256 = '4acbed6dd1c744b0376e3b1cf57ce906f9dc9e95e68824584c8099a63025a3c3'

# WinSW 2.12.0, the build for .NET Framework 4.6.1 (part of every Windows 10
# and 11). WinSW publishes no checksums: this is the SHA-256 of the file on
# its GitHub release page, taken on 30 Nov 2026.
$WinswVersion = '2.12.0'
$WinswUrl = "https://github.com/winsw/winsw/releases/download/v$WinswVersion/WinSW.NET461.exe"
$WinswSha256 = 'b5066b7bbdfba1293e5d15cda3caaea88fbeab35bd5b38c41c913d492aadfc4f'

# pip, only for the build (it isn't installed). SHA-256 as PyPI publishes it.
$PipVersion = '26.3'
$PipUrl = 'https://files.pythonhosted.org/packages/07/25/ee8c38ae72d66b844ce8eb9711ba905dba21ca1a8a0c960057c41cd23337/pip-26.3-py3-none-any.whl'
$PipSha256 = 'f3b60b20ffaadd4415ed7957212a38ac63fa4c5fa375bd0f4a797777940fad13'

# ---------- folders and the version ----------

$WindowsDir = $PSScriptRoot
$Repo = Split-Path $WindowsDir -Parent
$Build = Join-Path $WindowsDir 'build'
$Cache = Join-Path $Build 'cache'
$Stage = Join-Path $Build 'stage'

$Version = $Version.Trim() -replace '^[vV]', ''
if ($Version -notmatch '^\d+(\.\d+){0,3}$') {
    throw "Version '$Version' isn't a version number like 1.5 or 1.5.2."
}
# Windows' file version needs four numbers: 1.5 -> 1.5.0.0
$Parts = @($Version.Split('.'))
while ($Parts.Count -lt 4) { $Parts += '0' }
$NumericVersion = $Parts -join '.'

function Say([string]$Text) { Write-Host "== $Text" }

function Get-Pinned([string]$Url, [string]$Sha256) {
    # The file from the cache when its SHA-256 matches; downloaded otherwise.
    $file = Join-Path $Cache ([IO.Path]::GetFileName(([Uri]$Url).AbsolutePath))
    if ((Test-Path $file) -and ((Get-FileHash $file -Algorithm SHA256).Hash -eq $Sha256.ToUpper())) {
        Say "Using $([IO.Path]::GetFileName($file)) from the cache"
        return $file
    }
    Say "Downloading $Url"
    $part = "$file.part"
    Invoke-WebRequest -UseBasicParsing -Uri $Url -OutFile $part
    $got = (Get-FileHash $part -Algorithm SHA256).Hash
    if ($got -ne $Sha256.ToUpper()) {
        Remove-Item $part -Force
        throw "$Url doesn't match its pinned SHA-256 (expected $Sha256, got $got). Nothing was built."
    }
    Move-Item $part $file -Force
    return $file
}

function Invoke-Checked([string]$What, [scriptblock]$Command) {
    # A program's warnings on stderr aren't failures (Windows PowerShell 5.1
    # would stop at them): only its exit code counts.
    $ErrorActionPreference = 'Continue'
    & $Command
    if ($LASTEXITCODE -ne 0) { throw "$What failed (exit code $LASTEXITCODE)." }
}

function Write-Lines([string]$Path, [string[]]$Lines) {
    # ASCII with Windows line endings, no byte-order mark.
    [IO.File]::WriteAllText($Path, (($Lines -join "`r`n") + "`r`n"), [Text.Encoding]::ASCII)
}

# ---------- 1. empty windows\build (keeping the cache) ----------

Say "Building Firewalla Dashboard $Version for Windows"
New-Item -ItemType Directory -Force $Build, $Cache | Out-Null
Get-ChildItem $Build -Force | Where-Object { $_.FullName -ne $Cache } | Remove-Item -Recurse -Force
New-Item -ItemType Directory -Force $Stage | Out-Null

# ---------- 2. the pinned downloads ----------

$PythonZip = Get-Pinned $PythonUrl $PythonSha256
$WinswExe = Get-Pinned $WinswUrl $WinswSha256
$PipWheel = Get-Pinned $PipUrl $PipSha256

# ---------- 3. the staged folder ----------

Say 'Python'
$PyDir = Join-Path $Stage 'python'
Expand-Archive -Path $PythonZip -DestinationPath $PyDir
$Python = Join-Path $PyDir 'python.exe'
# The package's own python312._pth would win over every other ._pth (it is
# named after the DLL all three names share), so it goes; each name gets its
# own. pythonw.exe isn't used and would have none, so it goes too.
Remove-Item (Join-Path $PyDir 'python312._pth'), (Join-Path $PyDir 'pythonw.exe') -Force
Copy-Item $Python (Join-Path $PyDir 'firewalla-web.exe')
Copy-Item $Python (Join-Path $PyDir 'firewalla-worker.exe')
# Folders are relative to the ._pth file; no "import site": nothing else is
# added (no user folders, no PYTHONPATH).
$PthHeader = '# Where this Python looks for modules (windows\build.ps1). Nothing else is used.'
Write-Lines (Join-Path $PyDir 'python._pth') @($PthHeader, 'python312.zip', '.')
Write-Lines (Join-Path $PyDir 'firewalla-web._pth') @($PthHeader, 'python312.zip', '.', '..\packages\dashboard')
Write-Lines (Join-Path $PyDir 'firewalla-worker._pth') @($PthHeader, 'python312.zip', '.', '..\packages\worker')

Say 'Python packages'
# pip runs from its wheel in the staged Python itself (python pip.whl\pip).
$Pip = Join-Path $PipWheel 'pip'
foreach ($set in @(
        @{ Name = 'dashboard'; Requirements = (Join-Path $Repo 'requirements.txt') },
        @{ Name = 'worker'; Requirements = (Join-Path $Repo 'claude-worker\requirements.txt') })) {
    $target = Join-Path $Stage "packages\$($set.Name)"
    Invoke-Checked "pip for packages\$($set.Name)" {
        & $Python $Pip install --no-input --disable-pip-version-check --no-cache-dir --no-compile `
            --target $target --platform win_amd64 --python-version 3.12 --implementation cp `
            --only-binary=:all: -r $set.Requirements
    }
    # The scripts folder (uvicorn.exe and the like, made for a Python that isn't
    # there) isn't needed: the launcher runs python -m uvicorn.
    Remove-Item (Join-Path $target 'bin') -Recurse -Force -ErrorAction SilentlyContinue
}

Say 'The program'
# Only what git tracks or would track (new files not committed yet), never what
# .gitignore leaves out, so nothing of this copy's own (config, data, logs, the
# product photos left out of the shared copy) can end up in the installer.
$Tracked = @(& git -C $Repo ls-files --cached --others --exclude-standard -- app router claude-worker windows LICENSE NOTICES.md)
if ($LASTEXITCODE -ne 0 -or $Tracked.Count -eq 0) { throw 'git ls-files found no program files: run this inside the git checkout.' }
$Leave = @('windows/build.ps1', 'windows/installer.iss', 'windows/README-draft.md', 'claude-worker/Dockerfile')
foreach ($path in $Tracked) {
    if ($Leave -contains $path) { continue }
    $from = Join-Path $Repo $path
    if (-not (Test-Path $from -PathType Leaf)) { continue }   # deleted but not committed yet
    $to = Join-Path $Stage ($path -replace '/', '\')
    New-Item -ItemType Directory -Force (Split-Path $to -Parent) | Out-Null
    Copy-Item $from $to
}
# The service: the wrapper takes its settings from the .xml with its own name.
$ServiceDir = Join-Path $Stage 'service'
New-Item -ItemType Directory -Force $ServiceDir | Out-Null
Copy-Item $WinswExe (Join-Path $ServiceDir 'FirewallaDashboard.exe')
Move-Item (Join-Path $Stage 'windows\FirewallaDashboard.xml') (Join-Path $ServiceDir 'FirewallaDashboard.xml')

Say 'Compiling the Python files'
# The imported files ready-compiled, so each start doesn't compile them all
# again (the program never writes into its own folder). checked-hash: still right if a file's
# date changes when it is installed.
Invoke-Checked 'compileall' {
    & $Python -m compileall -q -j 0 --invalidation-mode checked-hash `
        (Join-Path $Stage 'packages') (Join-Path $Stage 'app')
}

Say 'Checking the staged Python'
# Each name finds its own packages, and only its own.
Invoke-Checked 'the web server check' { & (Join-Path $PyDir 'firewalla-web.exe') -c "import fastapi, uvicorn, requests, yaml, pydantic; print('web server: pydantic', pydantic.VERSION)" }
Invoke-Checked 'the Claude worker check' { & (Join-Path $PyDir 'firewalla-worker.exe') -c "import anthropic, pydantic; print('Claude worker: pydantic', pydantic.VERSION)" }
Invoke-Checked 'the launcher check (python.exe should see the standard library only)' {
    & $Python -c "import importlib.util, sys; sys.exit(1 if importlib.util.find_spec('pydantic') else 0)"
}

$StageBytes = (Get-ChildItem $Stage -Recurse -File | Measure-Object Length -Sum).Sum
Say ("Staged in {0} ({1:N0} MB)" -f $Stage, ($StageBytes / 1MB))

# ---------- 4. the installer ----------

$Iscc = $null
$Candidates = @(
    (Join-Path ${env:ProgramFiles(x86)} 'Inno Setup 6\ISCC.exe'),
    (Join-Path $env:ProgramFiles 'Inno Setup 6\ISCC.exe'),
    (Join-Path $env:LOCALAPPDATA 'Programs\Inno Setup 6\ISCC.exe')
)
foreach ($candidate in $Candidates) {
    if ($candidate -and (Test-Path $candidate)) { $Iscc = $candidate; break }
}
if (-not $Iscc) {
    $onPath = Get-Command ISCC.exe -ErrorAction SilentlyContinue
    if ($onPath) { $Iscc = $onPath.Source }
}
if (-not $Iscc) {
    Say 'Inno Setup 6 is not installed (no ISCC.exe found), so no installer was made.'
    Say "Everything up to it is ready in $Stage. Install Inno Setup 6 (https://jrsoftware.org/isdl.php) and run this again to make the installer."
    exit 0
}

Say "Making the installer with $Iscc"
Invoke-Checked 'Inno Setup' {
    & $Iscc /Qp "/DAppVersion=$Version" "/DAppNumericVersion=$NumericVersion" "/DStageDir=$Stage" "/DOutputDir=$Build" `
        (Join-Path $WindowsDir 'installer.iss')
}
$Setup = Join-Path $Build "FirewallaDashboard-Setup-$Version.exe"
if (-not (Test-Path $Setup)) { throw "Inno Setup finished but $Setup isn't there." }
Say ("Made {0} ({1:N1} MB)" -f $Setup, ((Get-Item $Setup).Length / 1MB))
