[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^\d+\.\d+\.\d+$')]
    [string]$Version,

    [switch]$SkipBuild
)

$ErrorActionPreference = 'Stop'

$repositoryRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$targetRoot = Join-Path $repositoryRoot 'target'
$packageName = "Harry-Porter-v$Version-windows-x86_64"
$outputRoot = Join-Path $targetRoot "package-v$Version"
$stagingDirectory = Join-Path $outputRoot $packageName
$archivePath = Join-Path $outputRoot "$packageName.zip"
$checksumPath = Join-Path $outputRoot 'SHA256SUMS.txt'
$executablePath = Join-Path $targetRoot 'release\harry-porter.exe'
$userManualPath = Join-Path $repositoryRoot 'docs\USER-MANUAL.md'
$releaseNotesPath = Join-Path $repositoryRoot "docs\releases\v$Version.md"

if (-not $SkipBuild) {
    & cargo build --release --locked -p harry-porter
    if ($LASTEXITCODE -ne 0) {
        throw 'The release build failed.'
    }
}

foreach ($requiredFile in @($executablePath, $userManualPath, (Join-Path $repositoryRoot 'LICENSE'))) {
    if (-not (Test-Path -LiteralPath $requiredFile -PathType Leaf)) {
        throw "Required package file is missing: $requiredFile"
    }
}

if (Test-Path -LiteralPath $outputRoot) {
    $resolvedOutput = (Resolve-Path -LiteralPath $outputRoot).Path
    $resolvedTarget = (Resolve-Path -LiteralPath $targetRoot).Path
    if (-not $resolvedOutput.StartsWith("$resolvedTarget\", [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "Refusing to replace a package directory outside target: $resolvedOutput"
    }
    Remove-Item -LiteralPath $resolvedOutput -Recurse -Force
}

New-Item -ItemType Directory -Path $stagingDirectory | Out-Null
Copy-Item -LiteralPath $executablePath -Destination $stagingDirectory
Copy-Item -LiteralPath (Join-Path $repositoryRoot 'LICENSE') -Destination $stagingDirectory
Copy-Item -LiteralPath $userManualPath -Destination (Join-Path $stagingDirectory 'USER-MANUAL.md')

if (Test-Path -LiteralPath $releaseNotesPath -PathType Leaf) {
    Copy-Item -LiteralPath $releaseNotesPath -Destination (Join-Path $stagingDirectory 'RELEASE-NOTES.md')
}

Compress-Archive -LiteralPath $stagingDirectory -DestinationPath $archivePath

$archiveEntries = tar -tf $archivePath
if ($LASTEXITCODE -ne 0) {
    throw 'The package could not be inspected after creation.'
}

$developerReadmeEntry = $archiveEntries | Where-Object {
    $_ -match '(^|/)README\.md$'
}
if ($developerReadmeEntry) {
    throw 'The contributor README must not be included in the release ZIP.'
}

$expectedManualEntry = "$packageName/USER-MANUAL.md"
if ($archiveEntries -notcontains $expectedManualEntry) {
    throw 'The user manual is missing from the release ZIP.'
}

$hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $archivePath).Hash.ToLowerInvariant()
"$hash  $packageName.zip" | Set-Content -LiteralPath $checksumPath -Encoding ascii

Write-Output "Created $archivePath"
Write-Output "Created $checksumPath"
