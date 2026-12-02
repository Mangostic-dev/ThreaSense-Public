#requires -Version 5.1
<#
.SYNOPSIS
    Lock down a ThreaSense installation on the barangay PC.

.DESCRIPTION
    Removes inherited permissions and applies least-privilege NTFS ACLs:
      * install folder  -> Administrators/SYSTEM full, Users read + execute (no edit)
      * data folder     -> Administrators/SYSTEM full, service account modify, Users none
      * secrets file    -> Administrators/SYSTEM/service account read only

    Run this ONLY on the deployment machine, as Administrator, after the first
    successful start (so the secrets file exists). It is a no-op unless -Apply
    is supplied, and it prints the exact commands first.

.EXAMPLE
    .\harden_deploy.ps1
    Dry run: shows what would change.

.EXAMPLE
    .\harden_deploy.ps1 -Apply -ServiceAccount ".\ThreaSenseSvc"
    Applies the ACLs and points the machine at the protected data folder.
#>
[CmdletBinding()]
param(
    [string]$InstallDir = $PSScriptRoot,
    [string]$DataDir = (Join-Path $env:ProgramData 'ThreaSense'),
    [string]$ServiceAccount = '',
    [int]$Port = 5000,
    [switch]$Apply,
    [switch]$ConfigureEnvironment
)

$ErrorActionPreference = 'Stop'

$AdminsSid = '*S-1-5-32-544'
$SystemSid = '*S-1-5-18'
$UsersSid  = '*S-1-5-32-545'
$SecretsFile = Join-Path $DataDir 'secrets.env'
$InstallApp = Join-Path $InstallDir 'app.py'

function Test-Admin {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Invoke-Acl {
    param([string]$Label, [string[]]$Arguments)
    Write-Host ""
    Write-Host "  $Label" -ForegroundColor Cyan
    Write-Host ("    icacls " + ($Arguments -join ' ')) -ForegroundColor DarkGray
    if ($Apply) {
        & icacls @Arguments | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "icacls failed for: $Label" }
    }
}

function Test-ThreaSenseRunning {
    param([int]$Port)
    try {
        $listeners = Get-NetTCPConnection -State Listen -LocalPort $Port -ErrorAction Stop
        return [bool]$listeners
    } catch {
        return $false
    }
}

function Move-InstanceData {
    param([string]$From, [string]$To)
    if (-not (Test-Path $From)) { return @() }
    New-Item -ItemType Directory -Force -Path $To | Out-Null
    $left = @()
    Get-ChildItem -LiteralPath $From -Force -File | ForEach-Object {
        $dest = Join-Path $To $_.Name
        if (Test-Path $dest) {
            Write-Host "    [keep] $($_.Name) (destination already exists)" -ForegroundColor DarkGray
            $left += $_.FullName
        } else {
            Move-Item -LiteralPath $_.FullName -Destination $dest
            Write-Host "    [move] $($_.Name)"
        }
    }
    return $left
}

Write-Host ""
Write-Host "  ThreaSense deployment hardening" -ForegroundColor Green
Write-Host "  -------------------------------"
Write-Host "  Install dir : $InstallDir"
Write-Host "  Data dir    : $DataDir"
Write-Host "  Account     : $(if ($ServiceAccount) { $ServiceAccount } else { '<not set>' })"
Write-Host "  Mode        : $(if ($Apply) { 'APPLY' } else { 'dry run (add -Apply to change anything)' })"

if (-not (Test-Path $InstallApp)) {
    throw "app.py not found in $InstallDir. Pass -InstallDir with the deployed folder."
}
if ($Apply -and -not (Test-Admin)) {
    throw "Run this from an elevated PowerShell window (Run as Administrator)."
}
if ($Apply -and -not $ServiceAccount) {
    throw "-ServiceAccount is required with -Apply (example: -ServiceAccount '.\ThreaSenseSvc' or 'NT AUTHORITY\SYSTEM')."
}

Invoke-Acl -Label 'Install folder: staff can read/run, not edit' -Arguments @(
    $InstallDir, '/inheritance:r', '/grant:r',
    "${AdminsSid}:(OI)(CI)F", "${SystemSid}:(OI)(CI)F", "${UsersSid}:(OI)(CI)RX"
)

if ($Apply) {
    New-Item -ItemType Directory -Force -Path $DataDir | Out-Null
}

$dataAcl = @(
    $DataDir, '/inheritance:r', '/grant:r',
    "${AdminsSid}:(OI)(CI)F", "${SystemSid}:(OI)(CI)F"
)
if ($ServiceAccount) {
    $dataAcl += "${ServiceAccount}:(OI)(CI)M"
}
Invoke-Acl -Label 'Data folder: only the service account can write' -Arguments $dataAcl

if (Test-Path $SecretsFile) {
    $secretAcl = @(
        $SecretsFile, '/inheritance:r', '/grant:r',
        "${AdminsSid}:F", "${SystemSid}:F"
    )
    if ($ServiceAccount) {
        $secretAcl += "${ServiceAccount}:R"
    }
    # Set the read-only attribute before narrowing the ACL: afterwards the
    # installing account may only have Read via the service-account entry.
    Write-Host "    attrib +R `"$SecretsFile`"" -ForegroundColor DarkGray
    if ($Apply) {
        & attrib +R $SecretsFile
    }
    Invoke-Acl -Label 'Secrets: read-only, admins and service account only' -Arguments $secretAcl
} else {
    Write-Host ""
    Write-Host "  [skip] $SecretsFile does not exist yet. Start the app once, then re-run with -Apply." -ForegroundColor Yellow
}

if ($Apply -and $ConfigureEnvironment) {
    if (Test-ThreaSenseRunning -Port $Port) {
        throw "ThreaSense is still listening on port $Port. Stop it (Ctrl+C) before moving the database."
    }

    Write-Host ""
    Write-Host "  Moving instance data into the protected folder..." -ForegroundColor Cyan
    $leftovers = @(Move-InstanceData -From (Join-Path $InstallDir 'instance') -To $DataDir)

    & setx /M THREASENSE_INSTANCE_DIR $DataDir | Out-Null
    & setx /M THREASENSE_SECRETS_FILE $SecretsFile | Out-Null
    Write-Host ""
    Write-Host "  Machine environment updated:" -ForegroundColor Cyan
    Write-Host "    THREASENSE_INSTANCE_DIR = $DataDir"
    Write-Host "    THREASENSE_SECRETS_FILE = $SecretsFile"

    if ($leftovers.Count -gt 0) {
        Write-Host ""
        Write-Host "  [WARN] These files stayed in the install folder and still contain data:" -ForegroundColor Yellow
        $leftovers | ForEach-Object { Write-Host "         $_" -ForegroundColor Yellow }
        Write-Host "         Verify the app, then delete them so staff cannot read the old copy." -ForegroundColor Yellow
    }
} elseif ($Apply) {
    Write-Host ""
    Write-Host "  [info] Machine environment not changed (add -ConfigureEnvironment to set it)." -ForegroundColor Yellow
}

if ($Apply) {
    Write-Host ""
    Write-Host "  Effective permissions:" -ForegroundColor Cyan
    & icacls $InstallDir
    & icacls $DataDir
}

Write-Host ""
Write-Host "  Done. $(if (-not $Apply) { 'Nothing was changed (dry run).' } else { 'ACLs applied.' })" -ForegroundColor Green
Write-Host "  Back up the secrets file separately from the database before handover." -ForegroundColor Yellow
