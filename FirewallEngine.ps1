# NetGuard V1.2.1 - Windows PowerShell 5.1 / local firewall and browser policy.
param([Parameter(Mandatory=$true)][ValidateSet('Status','EnsureBackup','Apply','Restore','Export','DiscoverApps')][string]$Action)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'
[Console]::InputEncoding = New-Object System.Text.UTF8Encoding($false)
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$prefix = 'NetGuard-71B8A4-'
$root = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'NetGuard71B8A4'
$backup = Join-Path $root 'original.wfw'
$state = Join-Path $root 'policy.json'
$log = Join-Path $root 'operations.log'
$rollback = Join-Path $root 'transaction.wfw'
$previousState = Join-Path $root 'transaction.json'
$firewallOriginal = Join-Path $root 'firewall-original.json'
$browserOriginal = Join-Path $root 'browser-original.clixml'
$browserTransaction = Join-Path $root 'browser-transaction.clixml'
$browserRoots = @{Chrome='SOFTWARE\Policies\Google\Chrome'; Edge='SOFTWARE\Policies\Microsoft\Edge'}
$browserLists = @('URLBlocklist','URLAllowlist','ExtensionInstallBlocklist','ExtensionInstallAllowlist','ExtensionInstallForcelist','DeveloperToolsAvailabilityAllowlist','DeveloperToolsAvailabilityBlocklist')
$browserScalars = @('DeveloperToolsAvailability','ExtensionSettings','DnsOverHttpsMode','ProxyMode')
$netsh = Join-Path ([Environment]::SystemDirectory) 'netsh.exe'
$mutex = $null; $locked = $false; $safeRoot = $false
function Log([string]$Message) {
    try { if ($script:safeRoot) { Add-Content -LiteralPath $log -Value ('{0:yyyy-MM-dd HH:mm:ss} | {1}' -f (Get-Date),$Message) -Encoding UTF8 } } catch { }
}
function Initialize-Storage {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Administrator rights required.' }
    if (-not (Test-Path -LiteralPath $root)) { New-Item -ItemType Directory -Path $root | Out-Null }
    $item = Get-Item -LiteralPath $root -Force
    if (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Unsafe data directory.' }
    $acl = Get-Acl -LiteralPath $root
    $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    if ($owner -notin @('S-1-5-18','S-1-5-32-544',$identity.User.Value)) { throw 'Unsafe data directory owner. Contact IT.' }
    $acl.SetAccessRuleProtection($true,$false)
    foreach ($r in @($acl.Access)) { $acl.RemoveAccessRuleAll($r) }
    foreach ($sid in @('S-1-5-18','S-1-5-32-544')) {
        $rule = [Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($sid), [Security.AccessControl.FileSystemRights]::FullControl, ([Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [Security.AccessControl.InheritanceFlags]::ObjectInherit), [Security.AccessControl.PropagationFlags]::None, [Security.AccessControl.AccessControlType]::Allow)
        $acl.AddAccessRule($rule)
    }
    Set-Acl -LiteralPath $root -AclObject $acl
    foreach ($f in @($backup,$state,$log,$rollback,$previousState,$browserOriginal,$browserTransaction,$firewallOriginal)) {
        if (Test-Path -LiteralPath $f) {
            $fi = Get-Item -LiteralPath $f -Force
            if ($fi.PSIsContainer -or ($fi.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw "Unsafe state file: $f" }
        }
    }
    $script:safeRoot = $true
}
function Export-Policy([string]$File) {
    if (Test-Path -LiteralPath $File) { throw "Refusing to overwrite backup: $File" }
    $msg = & $netsh advfirewall export $File 2>&1
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $File) -or (Get-Item -LiteralPath $File).Length -eq 0) { throw "Firewall export failed: $msg" }
}
function Import-Policy([string]$File) {
    if (-not (Test-Path -LiteralPath $File) -or (Get-Item -LiteralPath $File).Length -eq 0) { throw 'Backup missing or empty.' }
    $msg = & $netsh advfirewall import $File 2>&1
    if ($LASTEXITCODE -ne 0) { throw "Firewall import failed: $msg" }
}
# Verify the local policy fields and rule states which NetGuard changes.
# This is a semantic check, not a claim of byte-identical WFW files.
function Ensure-ExternalBackup {
    $target = Join-Path $root 'Firewall-Original.wfw'
    if (Test-Path -LiteralPath $target) {
        $item = Get-Item -LiteralPath $target -Force
        if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or !$item.Length) { throw 'Invalid external backup.' }
        return
    }
    $temp = Join-Path $root ("baseline-" + [guid]::NewGuid() + ".wfw")
    if (Test-Path -LiteralPath $backup) {
        Copy-Item -LiteralPath $backup -Destination $temp
        if ((Get-FileHash $temp).Hash -ne (Get-FileHash $backup).Hash) { throw 'Backup copy mismatch.' }
    } elseif ((Test-Path -LiteralPath $state) -or (Test-Path -LiteralPath $rollback)) {
        throw 'Original firewall backup missing; cannot label the current policy as original.'
    } else {
        Export-Policy $temp
    }
    if (!(Get-Item $temp).Length) { throw 'Invalid external backup.' }
    [IO.File]::Move($temp,$target)
    Log "External baseline saved: $target"
}
function Save-Checkpoint {
    $id = (Get-Date -Format 'yyyy-MM-dd_HH-mm-ss-fff') + '-' + [guid]::NewGuid().ToString('N').Substring(0,8)
    $file = Join-Path $root ("point-" + $id)
    Export-Policy ($file + '.wfw')
    $policy = Read-Config
    if ($null -ne $policy) {
        $owner = $policy.OwnerSid
        if (!$owner) { $owner = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value }
        if ($owner -notmatch '^S-1-[0-9-]+$') { throw 'Invalid policy owner.' }
        $final = Join-Path $root ("point-" + $owner + "_" + $id + ".json")
        Copy-Item -LiteralPath $state -Destination ($final + '.tmp')
        [IO.File]::Move(($final + '.tmp'),$final)
    }
    Log "Pre-change recovery point: $file"
}
function Get-FirewallFingerprint {
    $profiles = @(Get-NetFirewallProfile -PolicyStore PersistentStore | Sort-Object Name | Select-Object Name,Enabled,DefaultInboundAction,DefaultOutboundAction,AllowInboundRules,AllowLocalFirewallRules,AllowUnicastResponseToMulticast)
    $rules = @(Get-NetFirewallRule -PolicyStore PersistentStore | Sort-Object Name | Select-Object Name,Enabled,Action,Direction,Profile)
    return ([ordered]@{Profiles=$profiles;Rules=$rules} | ConvertTo-Json -Depth 8 -Compress)
}
function Get-RegistryValueFingerprint($values) {
    $items = @(foreach ($v in @($values | Sort-Object Name)) {
        [ordered]@{Name=[string]$v.Name;Kind=[string]$v.Kind;Data=$v.Data}
    })
    return (ConvertTo-Json -InputObject $items -Depth 12 -Compress)
}
function Assert-RestoredBrowsers($expected) {
    $current = @(Read-BrowserSnapshot)
    if (@($expected).Count -ne 2) { throw 'Invalid browser backup: expected Chrome and Edge.' }
    foreach ($entry in @($expected)) {
        $matches = @($current | Where-Object { $_.Browser -eq $entry.Browser })
        if ($matches.Count -ne 1) { throw 'Browser snapshot comparison failed.' }
        $found = $matches[0]
        if ((Get-RegistryValueFingerprint $entry.Values) -cne (Get-RegistryValueFingerprint $found.Values)) { throw "Restored browser values differ: $($entry.Browser)" }
        if ($entry.RootExists -and -not $found.RootExists) { throw "Restored browser root missing: $($entry.Browser)" }
        foreach ($list in @($entry.Lists)) {
            $other = @($found.Lists | Where-Object { $_.Name -eq $list.Name })
            if ($other.Count -ne 1 -or $list.Exists -ne $other[0].Exists -or (Get-RegistryValueFingerprint $list.Values) -cne (Get-RegistryValueFingerprint $other[0].Values)) { throw "Restored browser list differs: $($entry.Browser)/$($list.Name)" }
        }
    }
}
function Restore-Original {
    $cfg = Read-Config
    $hasFirewall = Test-Path -LiteralPath $backup
    $hasBrowser = Test-Path -LiteralPath $browserOriginal
    $hasBrowserTx = Test-Path -LiteralPath $browserTransaction
    if (-not $hasFirewall -and -not $hasBrowser -and -not $hasBrowserTx) { throw 'No original backup remains. Do not reset Windows Firewall blindly. Contact IT or use a previously exported WFW file.' }
    if ($null -ne $cfg -and $cfg.WebsiteMode -eq $true -and -not $hasBrowser) { throw 'Original browser backup missing. Automatic full restore cannot be confirmed. Existing backups retained.' }
    if (-not $hasFirewall -and $null -ne $cfg) { throw 'Original firewall backup missing. Automatic full restore cannot be confirmed.' }
    $browserSaved = $null
    if ($hasBrowser) { $browserSaved = @(Import-Clixml -LiteralPath $browserOriginal) }
    elseif ($hasBrowserTx) { $browserSaved = @(Import-Clixml -LiteralPath $browserTransaction) }
    if ($null -ne $browserSaved -and @($browserSaved).Count -ne 2) { throw 'Invalid browser backup; no changes made.' }
    $verifiedFirewall = $false
    $notes = @()
    if ($hasFirewall) {
        Log 'Restore: importing original WFW.'
        Import-Policy $backup
        if (Test-Path -LiteralPath $firewallOriginal) {
            $expected = (Get-Content -LiteralPath $firewallOriginal -Raw -Encoding UTF8).Trim()
            if ((Get-FirewallFingerprint) -cne $expected) { throw 'Restored local firewall profile/rule states differ from baseline. Backups retained.' }
            $verifiedFirewall = $true
            $notes += 'Local firewall profile and rule states match saved baseline.'
        } else {
            $left = @(Get-NetFirewallRule -PolicyStore PersistentStore | Where-Object { $_.Name -like "$prefix*" })
            if ($left.Count -gt 0) { throw 'NetGuard rules remain after WFW import. Backups retained.' }
            $notes += 'Legacy WFW imported; no NetGuard local rules remain. No pre-apply comparison baseline exists.'
        }
    } else { $notes += 'No firewall backup to import; only saved browser policies restored.' }
    if ($null -ne $browserSaved) {
        Log 'Restore: writing and comparing saved browser policies.'
        Write-BrowserSnapshot $browserSaved
        Assert-RestoredBrowsers $browserSaved
        $notes += 'Saved browser registry values and lists match. Close and reopen browsers to reload policies.'
        if (-not $hasBrowser) { $notes += 'Browser transaction snapshot used; earliest original not available.' }
    } else { $notes += 'No saved browser policy changes to restore.' }
    $effective = @(Get-NetFirewallRule -PolicyStore ActiveStore | Where-Object { $_.Name -like "$prefix*" -and $_.Enabled -eq 'True' })
    if ($effective.Count -gt 0) { throw 'Active NetGuard rules remain; review external policy. Backups retained.' }
    # Preserve recovery copies in the protected data directory before removing active metadata.
    $stamp = (Get-Date -Format 'yyyyMMdd-HHmmss') + '-' + [guid]::NewGuid().ToString('N').Substring(0,8)
    foreach ($f in @($backup,$browserOriginal,$firewallOriginal,$browserTransaction,$rollback,$previousState,$state)) {
        if (Test-Path -LiteralPath $f) {
            $dest = Join-Path $root ('restored-' + $stamp + '-' + [IO.Path]::GetFileName($f))
            Copy-Item -LiteralPath $f -Destination $dest -ErrorAction Stop
            if ((Get-FileHash -LiteralPath $f).Hash -ne (Get-FileHash -LiteralPath $dest).Hash) { throw 'Recovery archive verification failed. Backups retained.' }
        }
    }
    Log ('Restore archive: restored-' + $stamp)
    Remove-Transaction
    foreach ($f in @($state,$browserOriginal,$firewallOriginal,$backup)) { if (Test-Path -LiteralPath $f) { Remove-Item -LiteralPath $f -Force } }
    $result = Get-Status
    $result.RestoreVerified = ($verifiedFirewall -and -not ($hasBrowserTx -and -not $hasBrowser))
    $result.Message = ($notes -join "`r`n")
    $result.Details = $result.Message + "`r`nRecovery archive: " + $root + "\restored-" + $stamp + "-*`r`n" + $result.Details
    Log ('Restore completed: ' + ($notes -join ' '))
    return $result
}
function Read-Config {
    if (Test-Path -LiteralPath $state) { return (Get-Content -LiteralPath $state -Raw -Encoding UTF8 | ConvertFrom-Json) }
    return $null
}

# All registry access is explicitly to the machine's native 64-bit view.
function Open-BrowserRegistry {
    return [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine,[Microsoft.Win32.RegistryView]::Registry64)
}
function Read-RegistryValues($key,[string[]]$names) {
    foreach ($n in @($names | Sort-Object)) {
        $kind = $key.GetValueKind($n).ToString()
        if ($kind -notin @('DWord','QWord','Binary','MultiString','String','ExpandString')) { throw "Unsupported existing registry value kind: $kind" }
        [pscustomobject]@{Name=$n; Kind=$kind; Data=$key.GetValue($n,$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)}
    }
}
function Read-BrowserSnapshot {
    $reg = Open-BrowserRegistry
    try {
        foreach ($browser in @('Chrome','Edge')) {
            $base = $browserRoots[$browser]
            $key = $reg.OpenSubKey($base)
            $values = @()
            if ($null -ne $key) {
                try { $values = @(Read-RegistryValues $key @($key.GetValueNames() | Where-Object { $_ -in $browserScalars })) } finally { $key.Dispose() }
            }
            $lists = @()
            foreach ($list in $browserLists) {
                $lk = $reg.OpenSubKey("$base\$list")
                $exists = $null -ne $lk
                $listValues = @()
                if ($exists) {
                    try {
                        if ($lk.SubKeyCount -gt 0) { throw "Unexpected nested registry policy: $browser/$list" }
                        $listValues = @(Read-RegistryValues $lk ($lk.GetValueNames()))
                    } finally { $lk.Dispose() }
                }
                $lists += [pscustomobject]@{Name=$list; Exists=$exists; Values=$listValues}
            }
            [pscustomobject]@{Browser=$browser; RootExists=($null -ne $key); Values=$values; Lists=$lists}
        }
    } finally { $reg.Dispose() }
}
function Write-RegistryValue($key,$value) {
    $kind = [Microsoft.Win32.RegistryValueKind]([string]$value.Kind)
    $data = $value.Data
    switch ($kind.ToString()) {
        'DWord' { $data = [int]$data }
        'QWord' { $data = [long]$data }
        'Binary' { $data = [byte[]]$data }
        'MultiString' { $data = [string[]]$data }
        'String' { $data = [string]$data }
        'ExpandString' { $data = [string]$data }
        default { throw "Unsupported registry value kind: $kind" }
    }
    $key.SetValue([string]$value.Name,$data,$kind)
}
function Write-BrowserSnapshot($snapshot) {
    $reg = Open-BrowserRegistry
    try {
        foreach ($entry in @($snapshot)) {
            $base = $browserRoots[[string]$entry.Browser]
            if (-not $base) { throw 'Invalid browser backup.' }
            $key = $reg.CreateSubKey($base)
            try {
                foreach ($n in $browserScalars) { $key.DeleteValue($n,$false) }
                foreach ($v in @($entry.Values)) {
                    if ($v.Name -notin $browserScalars) { throw 'Invalid saved policy value.' }
                    Write-RegistryValue $key $v
                }
                foreach ($list in @($entry.Lists)) {
                    if ($list.Name -notin $browserLists) { throw 'Invalid saved policy list.' }
                    $key.DeleteSubKeyTree([string]$list.Name,$false)
                    if ($list.Exists) {
                        $lk = $key.CreateSubKey([string]$list.Name)
                        try { foreach ($v in @($list.Values)) { Write-RegistryValue $lk $v } } finally { $lk.Dispose() }
                    }
                }
                $empty = $key.ValueCount -eq 0 -and $key.SubKeyCount -eq 0
            } finally { $key.Dispose() }
            if (-not $entry.RootExists -and $empty) { $reg.DeleteSubKey($base,$false) }
        }
    } finally { $reg.Dispose() }
}
function New-ListValues([string[]]$values) {
    $i = 0
    foreach ($value in $values) { $i++; [pscustomobject]@{Name=[string]$i;Kind='String';Data=$value} }
}
function Get-WebsiteFilters($cfg) {
    foreach ($site in @($cfg.Websites | Where-Object { $_.Enabled -eq $true })) {
        $domain = [string]$site.Host
        if ($site.IncludeSubdomains -ne $true) { $domain = '.' + $domain }
        # Both HTTP and HTTPS; exact host is indicated by a leading dot in Chromium filters.
        'http://' + $domain
        'https://' + $domain
    }
}
function New-BrowserSnapshot($cfg,$original) {
    $filters = @(Get-WebsiteFilters $cfg)
    foreach ($entry in @($original)) {
        if ($cfg.WebsiteMode -ne $true -or $cfg.([string]$entry.Browser) -ne $true) { $entry; continue }
        $lists = @()
        foreach ($list in $browserLists) {
            $values = @(); $exists = $false
            switch ($list) {
                'URLBlocklist' { $exists=$true; $values=@(New-ListValues @('*')) }
                'URLAllowlist' { $exists=$true; $values=@(New-ListValues $filters) }
                'ExtensionInstallBlocklist' { $exists=$true; $values=@(New-ListValues @('*')) }
            }
            $lists += [pscustomobject]@{Name=$list;Exists=$exists;Values=$values}
        }
        $values = @(
            [pscustomobject]@{Name='DeveloperToolsAvailability';Kind='DWord';Data=2}
            [pscustomobject]@{Name='ExtensionSettings';Kind='String';Data='{"*":{"installation_mode":"blocked"}}'}
            [pscustomobject]@{Name='DnsOverHttpsMode';Kind='String';Data='off'}
            [pscustomobject]@{Name='ProxyMode';Kind='String';Data='direct'}
        )
        [pscustomobject]@{Browser=$entry.Browser;RootExists=$true;Values=$values;Lists=$lists}
    }
}
function Test-BrowserPolicies($cfg) {
    if ($null -eq $cfg -or $cfg.WebsiteMode -ne $true) { return $true }
    if (-not (Test-Path -LiteralPath $browserOriginal)) { return $false }
    $expected = @(New-BrowserSnapshot $cfg @(Import-Clixml -LiteralPath $browserOriginal))
    if ($expected.Count -ne 2 -or @($expected | Where-Object { $_.Browser -eq "Chrome" }).Count -ne 1 -or @($expected | Where-Object { $_.Browser -eq "Edge" }).Count -ne 1) { return $false }
    $actual = @(Read-BrowserSnapshot)
    # Canonical sorting of registry values; compare only selected browsers.
    foreach ($entry in @($expected | Where-Object { $cfg.([string]$_.Browser) -eq $true })) {
        $found = @($actual | Where-Object { $_.Browser -eq $entry.Browser })[0]
        $left = @($entry.Values | Sort-Object Name | ForEach-Object { '{0}:{1}:{2}' -f $_.Name,$_.Kind,$_.Data })
        $right = @($found.Values | Sort-Object Name | ForEach-Object { '{0}:{1}:{2}' -f $_.Name,$_.Kind,$_.Data })
        if (($left -join "`n") -cne ($right -join "`n")) { return $false }
        foreach ($list in $entry.Lists) {
            $other = @($found.Lists | Where-Object { $_.Name -eq $list.Name })[0]
            if ($list.Exists -ne $other.Exists) { return $false }
            $l = @($list.Values | Sort-Object Name | ForEach-Object { '{0}:{1}:{2}' -f $_.Name,$_.Kind,$_.Data })
            $r = @($other.Values | Sort-Object Name | ForEach-Object { '{0}:{1}:{2}' -f $_.Name,$_.Kind,$_.Data })
            if (($l -join "`n") -cne ($r -join "`n")) { return $false }
        }
    }
    return $true
}
function Get-BrowserPaths($cfg) {
    if ($cfg.WebsiteMode -ne $true) { return }
    $folders = @($env:ProgramFiles,${env:ProgramFiles(x86)}) | Where-Object { $_ } | Select-Object -Unique
    foreach ($browser in @('Chrome','Edge')) {
        if ($cfg.$browser -ne $true) { continue }
        $relative = if ($browser -eq 'Chrome') { 'Google\Chrome\Application\chrome.exe' } else { 'Microsoft\Edge\Application\msedge.exe' }
        $paths = @($folders | ForEach-Object { Join-Path $_ $relative } | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf })
        if ($paths.Count -eq 0) { throw "$browser not installed in Program Files. Install the machine-wide browser or uncheck it." }
        $paths
    }
}
function Check-Websites($cfg) {
    if (@($cfg.Websites).Count -gt 500) { throw 'Maximum 500 websites.' }
    if ($cfg.WebsiteMode -ne $true) { return }
    if ($cfg.Chrome -ne $true -and $cfg.Edge -ne $true) { throw 'Select Chrome or Edge.' }
    if (@($cfg.Websites | Where-Object { $_.Enabled -eq $true }).Count -eq 0) { throw 'Add an enabled website.' }
    foreach ($site in @($cfg.Websites)) {
        $domain = [string]$site.Host
        if ($domain.Length -gt 253 -or $domain -notmatch '^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$' -or [Uri]::CheckHostName($domain) -ne [UriHostNameType]::Dns) { throw "Invalid website domain: $domain" }
    }
    foreach ($rule in @($cfg.Rules)) {
        if (($rule.PackageFamilyName -match '(?i)(MozillaFirefox|MicrosoftEdge|GoogleChrome|BraveBrowser|OperaBrowser)') -or [IO.Path]::GetFileName([string]$rule.ExePath) -in @('chrome.exe','msedge.exe','firefox.exe','brave.exe','opera.exe','vivaldi.exe','iexplore.exe','chromium.exe','tor.exe','browser.exe','msedgewebview2.exe')) { throw 'Remove browsers from the application list when website filtering is enabled. Select Chrome/Edge in website settings.' }
    }
}

function Get-Status {
    $cfg = Read-Config
    $has = (Test-Path -LiteralPath $backup) -or (Test-Path -LiteralPath $browserOriginal) -or (Test-Path -LiteralPath $browserTransaction)
    $profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore)
    $allows = @(Get-NetFirewallRule -PolicyStore ActiveStore | Where-Object { $_.Enabled -eq 'True' -and $_.Action -eq 'Allow' })
    $expected = @(); if ($null -ne $cfg) { $expected = @($cfg.RuleNames) }
    $extra = @($allows | Where-Object { $_.Name -notin $expected })
    $missing = @($expected | Where-Object { $_ -notin @($allows.Name) })
    $bad = @($profiles | Where-Object {
        $_.Enabled -ne 'True' -or $_.DefaultInboundAction -ne 'Block' -or $_.DefaultOutboundAction -ne 'Block' -or
        $_.AllowLocalFirewallRules -eq 'False' -or $_.AllowInboundRules -eq 'False' -or @($_.DisabledInterfaceAliases | Where-Object { $_ -and $_ -ne 'NotConfigured' }).Count -gt 0
    })
    $pending = (Test-Path -LiteralPath $rollback) -or (Test-Path -LiteralPath $browserTransaction)
    $browserOk = Test-BrowserPolicies $cfg
    $appFiltersOk = Test-AppFilters $cfg
    $verified = $has -and ($null -ne $cfg) -and $expected.Count -gt 0 -and $bad.Count -eq 0 -and $profiles.Count -eq 3 -and $extra.Count -eq 0 -and $missing.Count -eq 0 -and -not $pending -and $browserOk -and $appFiltersOk
    $lines = @($profiles | ForEach-Object { '{0}: enabled={1}, inbound={2}, outbound={3}' -f $_.Name,$_.Enabled,$_.DefaultInboundAction,$_.DefaultOutboundAction })
    $lines += "Enabled allow rules: $($allows.Count); expected: $($expected.Count); unexpected: $($extra.Count); missing: $($missing.Count)"
    if ($has) {
        $lines += @($extra | Select-Object -First 12 | ForEach-Object { 'Unexpected: ' + $_.DisplayName + ' [' + $_.PolicyStoreSourceType + ']' })
        $lines += @($missing | ForEach-Object { 'Missing: ' + $_ })
        if ($bad.Count) { $lines += 'One or more profiles differ from the required policy.' }
    }
    if ($null -ne $cfg -and $cfg.WebsiteMode -eq $true) { $lines += "Browser HKLM policies match: $browserOk. Restart browser and inspect chrome://policy or edge://policy; live traffic not verified." }
    if (-not $appFiltersOk) { $lines += 'Application filter mismatch or packaged desktop path changed. Reapply protection after reviewing the installed app.' }
    if ($pending) { $lines += 'Interrupted transaction detected. Restore original settings before applying again.' }
    return @{Ok=$true; HasBackup=$has; Verified=$verified; Pending=$pending; Config=$cfg; Details=($lines -join "`r`n"); BackupPath=$backup; LogPath=$log; Message=''}
}
function Get-PackageSid([string]$Family) {
    if (-not ('NetGuard.PackageIdentity' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Security.Principal;
namespace NetGuard {
 public static class PackageIdentity {
  [DllImport("userenv.dll", CharSet=CharSet.Unicode)]
  static extern int DeriveAppContainerSidFromAppContainerName(string name, out IntPtr sid);
  [DllImport("advapi32.dll")] static extern IntPtr FreeSid(IntPtr sid);
  public static string Sid(string family) {
   IntPtr p; int hr=DeriveAppContainerSidFromAppContainerName(family, out p);
   if(hr!=0) Marshal.ThrowExceptionForHR(hr);
   if(p==IntPtr.Zero) throw new InvalidOperationException("No package SID returned.");
   try { return new SecurityIdentifier(p).Value; } finally { FreeSid(p); }
  }
 }
}
'@
    }
    return [NetGuard.PackageIdentity]::Sid($Family)
}
function Get-PackageApplications($pkg, $startNames) {
    $manifest = Get-AppxPackageManifest -Package $pkg.PackageFullName -ErrorAction Stop
    foreach ($app in @($manifest.SelectNodes("//*[local-name()='Applications']/*[local-name()='Application']"))) {
        $appId = $app.GetAttribute('Id')
        if (-not $appId) { continue }
        $entry = $app.GetAttribute('EntryPoint')
        $trust = @($app.Attributes | Where-Object {$_.LocalName -eq 'TrustLevel'} | ForEach-Object {$_.Value}) -join ''
        $runtime = @($app.Attributes | Where-Object {$_.LocalName -eq 'RuntimeBehavior'} | ForEach-Object {$_.Value}) -join ''
        $kind = 'AppContainer'
        if ($entry -eq 'Windows.FullTrustApplication' -or $trust -eq 'mediumIL' -or $runtime -in @('packagedClassicApp','win32App')) { $kind = 'PackagedDesktop' }
        elseif ($trust -ne 'appContainer' -and $runtime -ne 'windowsApp' -and -not $entry) { continue }
        $exe = ''; $relative = $app.GetAttribute('Executable')
        if ($relative -and $pkg.InstallLocation -and -not [IO.Path]::IsPathRooted($relative)) {
            $base = [IO.Path]::GetFullPath($pkg.InstallLocation).TrimEnd('\') + '\'
            $candidate = [IO.Path]::GetFullPath((Join-Path $base $relative))
            if ($candidate.StartsWith($base,[StringComparison]::OrdinalIgnoreCase) -and $candidate -match '\.exe$') { $exe = $candidate }
        }
        if ($kind -eq 'PackagedDesktop' -and -not $exe) { continue }
        $aumid = $pkg.PackageFamilyName + '!' + $appId
        $name = $pkg.Name + ' / ' + $appId
        if ($startNames.ContainsKey($aumid)) { $name = $startNames[$aumid] }
        $sid = ''; if ($kind -eq 'AppContainer') { $sid = Get-PackageSid $pkg.PackageFamilyName }
        [pscustomobject]@{DisplayName=[string]$name;AppKind=$kind;ExePath=$exe;InstallLocation=[string]$pkg.InstallLocation;PackageFamilyName=[string]$pkg.PackageFamilyName;PackageFullName=[string]$pkg.PackageFullName;AppId=$appId;PackageSid=$sid;Protocol='Any';RemoteAddress='Any';RemotePort='Any'}
    }
}
function Discover-Apps {
    $startNames = @{}
    try { Get-StartApps -ErrorAction Stop | ForEach-Object { $startNames[[string]$_.AppID] = [string]$_.Name } } catch { Log ('Get-StartApps: ' + $_.Exception.Message) }
    $apps = New-Object 'System.Collections.Generic.List[object]'
    $seen = @{}
    foreach ($pkg in @(Get-AppxPackage -PackageTypeFilter Main -ErrorAction Stop | Where-Object { -not $_.IsFramework -and -not $_.IsResourcePackage })) {
        try {
            foreach ($a in @(Get-PackageApplications $pkg $startNames)) {
                $id = $a.PackageFamilyName + '!' + $a.AppId
                if (-not $seen.ContainsKey($id)) { $seen[$id]=$true; $apps.Add($a) }
            }
        } catch { Log ('Skipped package ' + $pkg.Name + ': ' + $_.Exception.Message) }
    }
    # Unpackaged Store Win32 apps have no dependable package identity. List conventional Start shortcuts too.
    try {
        $shell = New-Object -ComObject WScript.Shell
        foreach ($folder in @([Environment]::GetFolderPath('Programs'),[Environment]::GetFolderPath('CommonPrograms')) | Select-Object -Unique) {
            if (-not $folder -or -not (Test-Path -LiteralPath $folder)) { continue }
            foreach ($link in @(Get-ChildItem -LiteralPath $folder -Filter '*.lnk' -File -Recurse -ErrorAction SilentlyContinue)) {
                try {
                    $shortcut = $shell.CreateShortcut($link.FullName)
                    $exe = [Environment]::ExpandEnvironmentVariables([string]$shortcut.TargetPath)
                    if ($exe -notmatch '^[A-Za-z]:\\.*\.exe$' -or -not (Test-Path -LiteralPath $exe -PathType Leaf)) { continue }
                    if ($exe -match '\\WindowsApps\\' -or [IO.Path]::GetFileName($exe) -in @('explorer.exe','rundll32.exe','cmd.exe','powershell.exe','pwsh.exe','wscript.exe','cscript.exe','msiexec.exe')) { continue }
                    if ($seen.ContainsKey($exe)) { continue }; $seen[$exe]=$true
                    $apps.Add([pscustomobject]@{DisplayName=$link.BaseName;AppKind='Desktop';ExePath=$exe;InstallLocation=[IO.Path]::GetDirectoryName($exe);PackageFamilyName='';PackageFullName='';AppId='';PackageSid='';Protocol='Any';RemoteAddress='Any';RemotePort='Any'})
                } catch { Log ('Skipped shortcut ' + $link.Name + ': ' + $_.Exception.Message) }
            }
        }
    } catch { Log ('Desktop discovery: ' + $_.Exception.Message) }
    return @{Ok=$true;Apps=@($apps.ToArray() | Sort-Object DisplayName);Message=''}
}
function Resolve-Application($r) {
    if (-not $r.AppKind -or $r.AppKind -eq 'Desktop') { return }
    if ($r.AppKind -notin @('AppContainer','PackagedDesktop') -or [string]$r.PackageFamilyName -notmatch '^[A-Za-z0-9.\-]+_[A-Za-z0-9]+$') { throw 'Invalid package identity.' }
    $packages = @(Get-AppxPackage -PackageTypeFilter Main -ErrorAction Stop | Where-Object { $_.PackageFamilyName -eq $r.PackageFamilyName } | Sort-Object -Property Version -Descending)
    $match = $null
    foreach ($pkg in $packages) {
        $match = Get-PackageApplications $pkg @{} | Where-Object { $_.AppId -eq $r.AppId -and $_.AppKind -eq $r.AppKind } | Select-Object -First 1
        if ($null -ne $match) { break }
    }
    if ($null -eq $match) { throw ('Selected application is no longer registered for this Windows account: ' + $r.PackageFamilyName + '!' + $r.AppId) }
    foreach ($field in @('ExePath','InstallLocation','PackageFullName','PackageSid')) { $r.$field = $match.$field }
}
function Test-AppFilters($cfg) {
    if ($null -eq $cfg) { return $true }
    foreach ($r in @($cfg.Rules)) {
        if (-not $r.FirewallRuleName) { continue } # older configurations lack per-app mapping
        $rule = Get-NetFirewallRule -PolicyStore ActiveStore -Name $r.FirewallRuleName -ErrorAction SilentlyContinue
        if ($null -eq $rule) { return $false }
        $filter = $rule | Get-NetFirewallApplicationFilter
        if ($r.AppKind -eq 'AppContainer') {
            if ($filter.Package -ne $r.PackageSid -or $filter.Program -notin @('Any','',$null)) { return $false }
        } elseif ($filter.Program -ne $r.ExePath -or $filter.Package -notin @('Any','', $null)) { return $false }
        if ($r.AppKind -eq 'PackagedDesktop') {
            try { $copy = $r | ConvertTo-Json -Depth 8 | ConvertFrom-Json; Resolve-Application $copy; if ($copy.ExePath -ne $r.ExePath) { return $false } } catch { return $false }
        }
    }
    return $true
}

function Check-Config($cfg) {
    if ($null -eq $cfg -or (@($cfg.Rules).Count -lt 1 -and $cfg.WebsiteMode -ne $true) -or @($cfg.Rules).Count -gt 100) { throw 'Select up to 100 application rules or enable website filtering.' }
    foreach ($r in @($cfg.Rules)) { Resolve-Application $r }
    Check-Websites $cfg
    foreach ($r in @($cfg.Rules)) {
        $p = [string]$r.ExePath
        if ($r.AppKind -eq 'AppContainer') { if ($r.PackageSid -notmatch '^S-1-15-2-(\d+-){6}\d+$') { throw 'Invalid package SID.' } } elseif ($p -notmatch '^[A-Za-z]:\\' -or $p -notmatch '\.exe$' -or -not (Test-Path -LiteralPath $p -PathType Leaf)) { throw "Invalid executable: $p" }
        if ($r.Protocol -notin @('TCP','UDP','Any')) { throw 'Invalid protocol.' }
        if ($r.RemotePort -ne 'Any') {
            $port = 0
            if ($r.Protocol -eq 'Any' -or -not [int]::TryParse([string]$r.RemotePort,[ref]$port) -or $port -lt 1 -or $port -gt 65535) { throw 'Invalid remote port.' }
        }
        if ($r.RemoteAddress -ne 'Any') {
            $parts = ([string]$r.RemoteAddress).Split('/')
            $addr = $null; $bits = 0
            if ($parts.Count -gt 2 -or -not [Net.IPAddress]::TryParse($parts[0],[ref]$addr) -or $parts[0].Contains('%')) { throw 'Invalid IP address.' }
            $max = 128; if ($addr.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetwork) { $max = 32 }
            if ($parts.Count -eq 2 -and (-not [int]::TryParse($parts[1],[ref]$bits) -or $bits -lt 0 -or $bits -gt $max)) { throw 'Invalid CIDR.' }
        }
    }
}
function Add-Allow([hashtable]$ArgsMap) {
    $name = $prefix + [guid]::NewGuid().ToString('N')
    # Windows firewall friendly names cannot contain a pipe character (MS-FASP FW_RULE).
    $label = ([string]$ArgsMap.Display -replace '[|\x00-\x1F\x7F]', '-').Trim()
    if ([string]::IsNullOrWhiteSpace($label)) { $label = 'Application' }
    if ($label.Length -gt 200) { $label = $label.Substring(0,200) }
    $displayName = 'NetGuard - ' + $label
    $params = @{Name=$name;DisplayName=$displayName;Group='NetGuard71B8A4';PolicyStore='PersistentStore';Enabled='True';Profile='Any';Action='Allow';Direction=$ArgsMap.Direction;Program=$ArgsMap.Program;Protocol=$ArgsMap.Protocol;RemoteAddress=$ArgsMap.Address}
    if ($ArgsMap.LocalOnly) {
        $params.Profile = @('Domain','Private')
        $params.RemoteAddress = 'LocalSubnet'
    }
    if ($ArgsMap.Package) { [void]$params.Remove('Program'); $params.Package = $ArgsMap.Package }
    if ($ArgsMap.Port -ne 'Any') { $params.RemotePort = $ArgsMap.Port }
    if ($ArgsMap.LocalPort -ne 'Any') { $params.LocalPort = $ArgsMap.LocalPort }
    if ($ArgsMap.Service -ne 'Any') { $params.Service = $ArgsMap.Service }
    Log ('Creating rule: {0}; id={1}; direction={2}; program={3}; protocol={4}; remote={5}:{6}; service={7}; package={8}' -f $displayName,$name,$ArgsMap.Direction,$ArgsMap.Program,$ArgsMap.Protocol,$ArgsMap.Address,$ArgsMap.Port,$ArgsMap.Service,$ArgsMap.Package)
    try {
        New-NetFirewallRule @params -ErrorAction Stop | Out-Null
    } catch {
        $detail = 'New-NetFirewallRule failed for {0} [{1}]: {2} (ErrorId: {3})' -f $displayName,$name,$_.Exception.Message,$_.FullyQualifiedErrorId
        Log $detail
        throw $detail
    }
    return $name
}
function Add-LocalExceptions($cfg) {
    $system = [Environment]::SystemDirectory
    if ($cfg.AllowPrinting -eq $true) {
        foreach ($port in @('9100','631','515')) {
            Add-Allow @{
                Display="Network printing TCP $port"; Direction='Outbound'
                Program=(Join-Path $system 'spoolsv.exe'); Service='Spooler'
                Protocol='TCP'; Port=$port; LocalPort='Any'
                Address='LocalSubnet'; LocalOnly=$true
            }
        }
    }
    if ($cfg.AllowRdp -eq $true) {
        foreach ($protocol in @('TCP','UDP')) {
            Add-Allow @{
                Display="Remote Desktop $protocol"; Direction='Inbound'
                Program=(Join-Path $system 'svchost.exe'); Service='TermService'
                Protocol=$protocol; Port='Any'; LocalPort='3389'
                Address='LocalSubnet'; LocalOnly=$true
            }
        }
    }
}
function Remove-Transaction {
    foreach ($f in @($browserTransaction,$previousState,$rollback)) { if (Test-Path -LiteralPath $f) { Remove-Item -LiteralPath $f -Force } }
}
function Apply-Config($cfg) {
    Check-Config $cfg
    if ((Test-Path -LiteralPath $rollback) -or (Test-Path -LiteralPath $browserTransaction)) { throw 'Interrupted transaction exists. Restore original first.' }
    if ((Test-Path -LiteralPath $backup) -and -not (Test-Path -LiteralPath $state)) { throw 'Recovery backup exists without policy metadata. Restore original first.' }
    $first = -not (Test-Path -LiteralPath $backup)
    if ($first -and (Test-Path -LiteralPath $browserOriginal)) { throw 'Browser recovery backup exists without original WFW. Restore original first.' }
    # Avoid silently accepting unmanaged pre-existing interface exclusions.
    foreach ($p in @(Get-NetFirewallProfile -PolicyStore ActiveStore)) {
        if (@($p.DisabledInterfaceAliases | Where-Object { $_ -and $_ -ne 'NotConfigured' }).Count -gt 0) { throw 'Firewall-excluded interface detected. Resolve in Windows Firewall first.' }
    }
    Ensure-ExternalBackup
    Save-Checkpoint
    $browserPaths = @(Get-BrowserPaths $cfg)
    $browserFirst = $false
    $browserMutated = $false
    $snapshot = $false
    $stage = 'Backup'
    try {
        if ($first) {
            if (Test-Path -LiteralPath $firewallOriginal) { throw 'Orphan original comparison snapshot. Review recovery files first.' }
            Export-Policy $backup
            Get-FirewallFingerprint | Set-Content -LiteralPath $firewallOriginal -Encoding UTF8
        }
        Export-Policy $rollback
        $snapshot = $true
        if (Test-Path -LiteralPath $state) { Copy-Item -LiteralPath $state -Destination $previousState }
        $stage = 'Backup browser registry policies'
        if ($cfg.WebsiteMode -eq $true -or (Test-Path -LiteralPath $browserOriginal)) {
            $before = @(Read-BrowserSnapshot)
            # Keep the first browser snapshot even when upgrading an already protected V1.0.4 PC.
            $before | Export-Clixml -LiteralPath $browserTransaction -Depth 12
            if (-not (Test-Path -LiteralPath $browserOriginal)) {
                Copy-Item -LiteralPath $browserTransaction -Destination $browserOriginal
                $browserFirst = $true
            }
            $stage = 'Apply browser registry policies'
            $desired = @(New-BrowserSnapshot $cfg @(Import-Clixml -LiteralPath $browserOriginal))
            $browserMutated = $true
            Write-BrowserSnapshot $desired
            if (-not (Test-BrowserPolicies $cfg)) { throw 'Browser registry verification failed.' }
        }
        Log 'Applying whitelist.'
        $stage = 'Set-NetFirewallProfile'
        Log ('Stage: ' + $stage)
        Set-NetFirewallProfile -PolicyStore PersistentStore -Name Domain,Private,Public -Enabled True -DefaultInboundAction Block -DefaultOutboundAction Block -AllowInboundRules True -AllowUnicastResponseToMulticast False
        $stage = 'Enumerate local rules'
        Log ('Stage: ' + $stage)
        $local = @(Get-NetFirewallRule -PolicyStore PersistentStore)
        $stage = 'Remove old NetGuard rules'
        Log ('Stage: ' + $stage)
        $local | Where-Object { $_.Name -like "$prefix*" } | Remove-NetFirewallRule
        $stage = 'Disable existing allow rules'
        Log ('Stage: ' + $stage)
        $local | Where-Object { $_.Name -notlike "$prefix*" -and $_.Enabled -eq 'True' -and $_.Action -eq 'Allow' } | Disable-NetFirewallRule
        $stage = 'Create application and service rules'
        Log ('Stage: ' + $stage)
        $names = @()
        foreach ($r in @($cfg.Rules)) {
            $display = [string]$r.DisplayName; if (-not $display) { $display = [IO.Path]::GetFileName($r.ExePath) }
            $packageSid = ''; if ($r.AppKind -eq 'AppContainer') { $packageSid = $r.PackageSid }
            $ruleName = Add-Allow @{Display=$display;Direction='Outbound';Program=$r.ExePath;Package=$packageSid;Protocol=$r.Protocol;Address=$r.RemoteAddress;Port=$r.RemotePort;LocalPort='Any';Service='Any'}
            $r | Add-Member -NotePropertyName FirewallRuleName -NotePropertyValue $ruleName -Force
            $names += $ruleName
        }
        foreach ($browserPath in $browserPaths) {
            foreach ($webPort in @('80','443')) {
                $names += Add-Allow @{Display=([IO.Path]::GetFileName($browserPath) + ' web ' + $webPort);Direction='Outbound';Program=$browserPath;Protocol='TCP';Address='Any';Port=$webPort;LocalPort='Any';Service='Any'}
            }
        }
        $svchost = Join-Path ([Environment]::SystemDirectory) 'svchost.exe'
        if ($cfg.AllowDhcp -eq $true) {
            foreach ($dir in @('Outbound','Inbound')) {
                $names += Add-Allow @{Display="DHCP IPv4 $dir";Direction=$dir;Program=$svchost;Protocol='UDP';Address='0.0.0.0/0';Port='67';LocalPort='68';Service='Dhcp'}
            }
        }
        if ($cfg.AllowDns -eq $true -or $cfg.WebsiteMode -eq $true) {
            foreach ($proto in @('TCP','UDP')) {
                $names += Add-Allow @{Display="DNS $proto";Direction='Outbound';Program=$svchost;Protocol=$proto;Address='DNS';Port='53';LocalPort='Any';Service='Dnscache'}
            }
        }
        $names += @(Add-LocalExceptions $cfg)
        $stage = 'Save policy metadata'
        Log ('Stage: ' + $stage)
        $record = @{OwnerSid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value;AllowPrinting=($cfg.AllowPrinting -eq $true);AllowRdp=($cfg.AllowRdp -eq $true);Rules=@($cfg.Rules);AllowDhcp=($cfg.AllowDhcp -eq $true);AllowDns=($cfg.AllowDns -eq $true -or $cfg.WebsiteMode -eq $true);RuleNames=@($names);Websites=@($cfg.Websites);WebsiteMode=($cfg.WebsiteMode -eq $true);Chrome=($cfg.Chrome -eq $true);Edge=($cfg.Edge -eq $true)}
        $record | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $state -Encoding UTF8
        # Status checks the transaction flag too; use detailed checks before commit.
        $stage = 'Verify effective policy'
        Log ('Stage: ' + $stage)
        $check = Get-Status
        $effective = @(Get-NetFirewallRule -PolicyStore ActiveStore | Where-Object { $_.Enabled -eq 'True' -and $_.Action -eq 'Allow' })
        $profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore)
        $bad = @($profiles | Where-Object { $_.Enabled -ne 'True' -or $_.DefaultInboundAction -ne 'Block' -or $_.DefaultOutboundAction -ne 'Block' -or $_.AllowLocalFirewallRules -eq 'False' -or $_.AllowInboundRules -eq 'False' -or @($_.DisabledInterfaceAliases | Where-Object { $_ -and $_ -ne 'NotConfigured' }).Count -gt 0 })
        if ($bad.Count -gt 0 -or $profiles.Count -ne 3 -or @($effective | Where-Object { $_.Name -notin $names }).Count -gt 0 -or @($names | Where-Object { $_ -notin @($effective.Name) }).Count -gt 0) { throw ('Effective policy mismatch. GPO or other rules may override local policy. ' + $check.Details) }
        if (-not (Test-BrowserPolicies $cfg)) { throw 'Browser registry policy mismatch.' }
        if (-not (Test-AppFilters $cfg)) { throw 'Application filter mismatch.' }
        $stage = 'Commit transaction'
        Log ('Stage: ' + $stage)
        Remove-Transaction
        Log ('Whitelist applied. Rules: ' + $names.Count)
    } catch {
        $originalError = '[{0}] {1} (ErrorId: {2}; line: {3})' -f $stage,$_.Exception.Message,$_.FullyQualifiedErrorId,$_.InvocationInfo.ScriptLineNumber
        Log ('Apply error: ' + $originalError)
        if ($snapshot -and (Test-Path -LiteralPath $rollback)) {
            try {
                Import-Policy $rollback
                if ($browserMutated) { Write-BrowserSnapshot @(Import-Clixml -LiteralPath $browserTransaction) }
                if ($browserFirst -and (Test-Path -LiteralPath $browserOriginal)) { Remove-Item -LiteralPath $browserOriginal -Force }
                if (Test-Path -LiteralPath $previousState) { Copy-Item -LiteralPath $previousState -Destination $state -Force }
                elseif ($first -and (Test-Path -LiteralPath $state)) { Remove-Item -LiteralPath $state -Force }
                Remove-Transaction
                if ($first -and (Test-Path -LiteralPath $firewallOriginal)) { Remove-Item -LiteralPath $firewallOriginal -Force }
                if ($first -and (Test-Path -LiteralPath $backup)) { Remove-Item -LiteralPath $backup -Force }
                Log 'Apply failed; previous local policy restored.'
            } catch { throw "Apply failed AND rollback failed. Original backup: $backup. Error: $originalError. Rollback: $($_.Exception.Message)" }
            throw "Apply failed; previous local policy restored. $originalError"
        }
        # No firewall mutation was performed before snapshot was ready.
        throw "Apply could not start or transaction cleanup failed. Check backup and restore if needed. $originalError"
    }
    $result = Get-Status; $result.Message = 'Applied and checked.'; return $result
}
try {
    $mutex = New-Object Threading.Mutex($false,'Global\NetGuard71B8A4Firewall')
    try { $locked = $mutex.WaitOne(0) } catch [Threading.AbandonedMutexException] { $locked = $true }
    if (-not $locked) { throw 'Another NetGuard operation is running.' }
    Initialize-Storage
    Import-Module NetSecurity -ErrorAction Stop
    $raw = [Console]::In.ReadToEnd()
    switch ($Action) {
        'EnsureBackup' { Ensure-ExternalBackup; $result = @{Ok=$true} }
        'Status' { $result = Get-Status }
        'DiscoverApps' { $result = Discover-Apps }
        'Apply' { $result = Apply-Config ($raw | ConvertFrom-Json) }
        'Restore' {
            # Never block emergency recovery if archiving fails.
            try { Save-Checkpoint } catch { Log ("Recovery point unavailable: " + $_.Exception.Message) }
            $result = Restore-Original
        }
        'Export' {
            $target = [string](($raw | ConvertFrom-Json).Destination)
            if ($target -notmatch '^[A-Za-z]:\\' -or $target -notmatch '\.wfw$' -or (Test-Path -LiteralPath $target)) { throw 'Choose a new local .wfw file.' }
            if (Test-Path -LiteralPath $backup) { Copy-Item -LiteralPath $backup -Destination $target }
            else { Export-Policy $target }
            Log 'External WFW copy created.'
            $result = Get-Status; $result.Message = 'Backup exported.'
        }
    }
    [Console]::WriteLine(($result | ConvertTo-Json -Depth 12 -Compress))
    exit 0
} catch {
    $message = $_.Exception.Message
    Log ('ERROR: ' + $message)
    [Console]::WriteLine((@{Ok=$false;Message=$message;HasBackup=((Test-Path -LiteralPath $backup) -or (Test-Path -LiteralPath $browserOriginal) -or (Test-Path -LiteralPath $browserTransaction));BackupPath=$backup;LogPath=$log} | ConvertTo-Json -Compress))
    exit 1
} finally {
    if ($locked -and $null -ne $mutex) { $mutex.ReleaseMutex() }
    if ($null -ne $mutex) { $mutex.Dispose() }
}
