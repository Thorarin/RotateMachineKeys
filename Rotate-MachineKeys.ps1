# Copyright (c) 2026 Marcel Veldhuizen
# SPDX-License-Identifier: MIT
#Requires -Version 5.1
#Requires -RunAsAdministrator

<#
.SYNOPSIS
    Rotates auto-generated ASP.NET (.NET Framework 4.x) machine keys by deleting the stored
    secret of each application pool identity, then restarting the pools that use it.
 
.DESCRIPTION
    ASP.NET stores the auto-generated machine key secret per identity (SID), either under
    HKLM\SOFTWARE\[WOW6432Node\]Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys\<SID> or in the
    identity's own registry hive (only loaded while the pool runs with its profile loaded).
    This script deletes only the AutoGenKey* values. It never deletes the registry key
    itself, so ASP.NET Core Data Protection keys stored in its DataProtection subkey survive.
 
    Pools that share an identity (NetworkService, LocalSystem, a shared user) share one
    secret, so rotation is done per identity, and every v4.0 pool using that secret is
    restarted together.
 
    Every run writes an inventory CSV with a short fingerprint of each stored secret
    (a truncated SHA-256 hash, not the secret itself). Use -CompareWith on a later run to
    check that the fingerprints changed.
 
.PARAMETER ReportPath
    Where to write the inventory CSV. Default: machinekeys-<timestamp>.csv in the current folder.
 
.PARAMETER CompareWith
    An inventory CSV from an earlier run. Adds a column showing whether each pool's
    fingerprint changed since then. With this parameter the script only reports and
    never rotates.
 
.EXAMPLE
    .\Rotate-MachineKeys.ps1 -WhatIf
    Inventory only: shows apps, pools, stored keys and fingerprints, writes the CSV, changes nothing.
 
.EXAMPLE
    .\Rotate-MachineKeys.ps1
    Rotates. Asks for confirmation per identity (answer A for "Yes to All").
 
.EXAMPLE
    .\Rotate-MachineKeys.ps1 -CompareWith .\machinekeys-20261219-131500.csv
    After browsing the sites: checks that every rotated fingerprint has changed (report only).
 
.NOTES
    Copyright (c) 2026 Marcel Veldhuizen
    Licensed under the MIT License. See LICENSE in the project root.
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [string]$ReportPath = (Join-Path $PWD ('machinekeys-{0:yyyyMMdd-HHmmss}.csv' -f (Get-Date))),
    [string]$CompareWith
)
 
Set-StrictMode -Version 2.0
Import-Module WebAdministration -Verbose:$false
 
$keyValueNames = 'AutoGenKeyV4', 'AutoGenKey', 'AutoGenKeyFormat', 'AutoGenKeyCreationTime'
 
#region ---- Helpers -------------------------------------------------------------------------
function Get-MachineKeyValue([string]$PSPath, [string]$Name) {
    try {
        $v = Get-WebConfigurationProperty -PSPath $PSPath -Filter 'system.web/machineKey' -Name $Name -ErrorAction Stop
        # Depending on the attribute, IIS returns a ConfigurationAttribute (with .Value) or a plain string
        if ($v -and $v.PSObject.Properties['Value']) { "$($v.Value)" } else { "$v" }
    }
    catch {
        Write-Warning "Could not read machineKey/$Name for ${PSPath}: $($_.Exception.Message)"
        $null
    }
}
 
function Get-PoolSid([object]$PoolItem) {
    $pm = $PoolItem.processModel
    $acct = switch ("$($pm.identityType)") {
        'ApplicationPoolIdentity' { "IIS APPPOOL\$($PoolItem.Name)" }
        'NetworkService'          { 'NT AUTHORITY\NETWORK SERVICE' }
        'LocalService'            { 'NT AUTHORITY\LOCAL SERVICE' }
        'LocalSystem'             { 'NT AUTHORITY\SYSTEM' }
        default                   { $pm.userName }
    }
    try {
        ([Security.Principal.NTAccount]$acct).Translate([Security.Principal.SecurityIdentifier]).Value
    }
    catch {
        Write-Warning "Cannot resolve identity '$acct' of pool '$($PoolItem.Name)': $($_.Exception.Message)"
        $null
    }
}
 
function Get-AutoGenLocations([string]$Sid) {
    "HKLM:\SOFTWARE\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys\$Sid",
    "HKLM:\SOFTWARE\WOW6432Node\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys\$Sid",
    "Registry::HKEY_USERS\$Sid\Software\Microsoft\ASP.NET\4.0.30319.0"
}
 
function Get-Fingerprint([byte[]]$Bytes) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try { (-join ($sha.ComputeHash($Bytes) | ForEach-Object { $_.ToString('x2') })).Substring(0, 16) }
    finally { $sha.Dispose() }
}
 
function Get-StoredKeys([string]$Sid) {
    foreach ($loc in Get-AutoGenLocations $Sid) {
        $p = Get-ItemProperty -LiteralPath $loc -Name AutoGenKeyV4 -ErrorAction SilentlyContinue
        if ($p -and $p.AutoGenKeyV4) {
            [pscustomobject]@{ Location = $loc; Fingerprint = Get-Fingerprint $p.AutoGenKeyV4 }
        }
    }
}
 
function Get-Apps {
    foreach ($site in Get-Website) {
        # Each site can have several applications, each with its own app pool
        $appList = @([pscustomobject]@{ Path = '/'; Pool = $site.applicationPool })
        $appList += @(Get-WebApplication -Site $site.name | ForEach-Object { [pscustomobject]@{ Path = $_.path; Pool = $_.applicationPool } })
 
        foreach ($app in $appList) {
            $psPath = if ($app.Path -eq '/') { "IIS:\Sites\$($site.name)" } else { "IIS:\Sites\$($site.name)$($app.Path.Replace('/', '\'))" }
            [pscustomobject]@{
                SiteId     = $site.id
                Site       = $site.name
                App        = $app.Path
                Pool       = $app.Pool
                AutoGenKey = ((Get-MachineKeyValue $psPath 'validationKey') -like 'AutoGenerate*') -or
                             ((Get-MachineKeyValue $psPath 'decryptionKey') -like 'AutoGenerate*')
            }
        }
    }
}
 
function Get-PoolInventory([object[]]$Apps) {
    foreach ($poolItem in Get-ChildItem IIS:\AppPools) {
        $name     = $poolItem.Name
        $runtime  = "$($poolItem.managedRuntimeVersion)"
        $poolApps = @($Apps | Where-Object Pool -eq $name)
        $sid      = Get-PoolSid $poolItem
        $keys     = if ($sid) { @(Get-StoredKeys $sid) } else { @() }
        $workers  = @(Get-ChildItem "IIS:\AppPools\$name\WorkerProcesses" -ErrorAction SilentlyContinue)
 
        [pscustomobject]@{
            Pool            = $name
            Runtime         = if ($runtime) { $runtime } else { 'none' }
            Identity        = "$($poolItem.processModel.identityType)"
            Sid             = $sid
            State           = "$((Get-WebAppPoolState -Name $name).Value)"
            WorkerRunning   = $workers.Count -gt 0
            UsesAutoGenKey  = ($runtime -eq 'v4.0') -and (@($poolApps | Where-Object AutoGenKey).Count -gt 0)
            UsesExplicitKey = ($runtime -eq 'v4.0') -and (@($poolApps | Where-Object { -not $_.AutoGenKey }).Count -gt 0)
            Fingerprint     = (@($keys | ForEach-Object { $_.Fingerprint }) | Select-Object -Unique) -join '; '
            KeyLocations    = (@($keys | ForEach-Object { $_.Location -replace '^Registry::', '' })) -join '; '
            Apps            = (@($poolApps | ForEach-Object { if ($_.App -eq '/') { $_.Site } else { "$($_.Site)$($_.App)" } })) -join '; '
        }
    }
}
#endregion
 
#region ---- Inventory -----------------------------------------------------------------------
$apps  = @(Get-Apps)
$pools = @(Get-PoolInventory $apps)
 
$poolNames = @($pools | ForEach-Object { $_.Pool })
foreach ($a in $apps | Where-Object { $poolNames -notcontains $_.Pool }) {
    Write-Warning "Application $($a.Site)$($a.App) refers to app pool '$($a.Pool)', which does not exist."
}
 
$columns = @('Pool', 'Runtime', 'Identity', 'State', 'UsesAutoGenKey', 'Fingerprint')
if ($CompareWith) {
    $previous = @{}
    Import-Csv -LiteralPath $CompareWith | ForEach-Object { $previous[$_.Pool] = $_.Fingerprint }
    foreach ($p in $pools) {
        $old = if ($previous.ContainsKey($p.Pool)) { $previous[$p.Pool] } else { '' }
        $status = if ($old -and -not $p.Fingerprint) {
                      # A pool that doesn't use auto-generation never gets a new secret, and doesn't need one
                      if ($p.UsesAutoGenKey) { 'no key yet' } else { 'removed (not used)' }
                  }
                  elseif ($old -and $p.Fingerprint -eq $old) { 'UNCHANGED' }
                  elseif ($old) { 'rotated' }
                  elseif ($p.Fingerprint) { 'new since report' }
                  else { '' }
        $p | Add-Member -NotePropertyName PreviousFingerprint -NotePropertyValue $old
        $p | Add-Member -NotePropertyName RotationStatus -NotePropertyValue $status
    }
    $columns += 'PreviousFingerprint', 'RotationStatus'
}
$columns += 'KeyLocations'
 
Write-Host 'Applications:' -ForegroundColor Cyan
$apps | Sort-Object SiteId, App | Format-Table SiteId, Site, App, Pool, AutoGenKey -AutoSize | Out-Host
 
Write-Host 'Application pools:' -ForegroundColor Cyan
$pools | Sort-Object Pool | Format-Table -Property $columns -AutoSize -Wrap | Out-Host
 
$pools | Export-Csv -LiteralPath $ReportPath -NoTypeInformation -Encoding UTF8 -WhatIf:$false -Confirm:$false
Write-Host "Inventory written to $ReportPath" -ForegroundColor Cyan
 
if ($pools | Where-Object Runtime -eq 'v2.0') {
    Write-Warning 'Some pools run .NET CLR v2.0 (ASP.NET 2.0/3.5). Their keys live under ASP.NET\2.0.50727.0 and are not handled here.'
}
$explicit = @($pools | Where-Object UsesExplicitKey | ForEach-Object { $_.Pool })
if ($explicit.Count) {
    Write-Warning "Pools with apps that use an explicit machineKey (rotate those in web.config): $($explicit -join ', ')"
}
$noKey = @($pools | Where-Object { $_.UsesAutoGenKey -and -not $_.Fingerprint })
foreach ($p in $noKey) {
    $hint = if (-not $p.WorkerRunning) { 'the pool is not running, so a key in its profile hive cannot be seen; browse its site and run again' }
            else { 'already rotated, or no key generated yet' }
    Write-Warning "Pool '$($p.Pool)' uses an auto-generated key but none was found: $hint."
}
#endregion
 
#region ---- Rotation (per identity) -----------------------------------------------------------
if ($CompareWith) {
    # Verification mode: the fingerprints now present are the new keys, so never rotate them again here
    Write-Host 'Comparison only (-CompareWith): nothing was rotated.' -ForegroundColor Cyan
    return
}
 
$targets = @($pools | Where-Object { $_.Sid -and $_.Fingerprint } | Group-Object Sid)
if ($targets.Count -eq 0) {
    Write-Host 'No stored auto-generated machine keys found. Nothing to rotate.' -ForegroundColor Green
    return
}
 
$rotated = 0
foreach ($g in $targets) {
    $sid       = $g.Name
    $sharing   = @($pools | Where-Object Sid -eq $sid)
    $toRestart = @($sharing | Where-Object UsesAutoGenKey | ForEach-Object { $_.Pool })
    $poolList  = (@($sharing | ForEach-Object { $_.Pool })) -join ', '
    $action    = if ($toRestart.Count) { "Delete stored machine key, then restart $($toRestart -join ', ')" }
                 else { 'Delete unused stored machine key (no restart needed)' }
 
    if (-not $PSCmdlet.ShouldProcess("identity $sid (pools: $poolList)", $action)) { continue }
 
    $failed = $false
    foreach ($loc in Get-AutoGenLocations $sid) {
        if (-not (Test-Path -LiteralPath $loc)) { continue }
        foreach ($name in $keyValueNames) {
            if ($null -eq (Get-ItemProperty -LiteralPath $loc -Name $name -ErrorAction SilentlyContinue)) { continue }
            try {
                Remove-ItemProperty -LiteralPath $loc -Name $name -ErrorAction Stop -Confirm:$false
                Write-Verbose "Deleted $name from $loc"
            }
            catch {
                $failed = $true
                Write-Warning "Could not delete $name from ${loc}: $($_.Exception.Message)"
            }
        }
    }
    if ($failed) {
        Write-Warning "Not restarting pools for $sid because the key was not fully deleted."
        continue
    }
 
    foreach ($p in $toRestart) {
        if ((Get-WebAppPoolState -Name $p).Value -eq 'Started') {
            Write-Host "Restarting $p"
            try { Restart-WebAppPool -Name $p -ErrorAction Stop }
            catch { Write-Warning "Could not restart ${p}: $($_.Exception.Message). Restart it manually so it picks up a new key." }
        }
        else {
            Write-Host "$p is not started; it will use a new key when it starts."
        }
    }
    $rotated++
}
 
Write-Host ''
Write-Host "Rotated $rotated of $($targets.Count) identities. New keys are generated on the first request to each pool." -ForegroundColor Cyan
Write-Host "To verify: browse the sites, then run: .\Rotate-MachineKeys.ps1 -CompareWith '$ReportPath'" -ForegroundColor Cyan
#endregion
 