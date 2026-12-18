$ErrorActionPreference = 'Stop'
$ast = [scriptblock]::Create((Get-Content "$PSScriptRoot/../FirewallEngine.ps1" -Raw -Encoding UTF8)).Ast
foreach ($node in $ast.FindAll({
    param($n)
    $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -in @('Ensure-ExternalBackup','Save-Checkpoint','Read-Config')
}, $true)) {
    . ([scriptblock]::Create($node.Extent.Text))
}
function Log {}
function Export-Policy($file) { [IO.File]::WriteAllText($file,'current') }
$root = Join-Path $env:RUNNER_TEMP ([guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $root | Out-Null
$backup = Join-Path $root 'original.wfw'
$state = Join-Path $root 'policy.json'
$rollback = Join-Path $root 'transaction.wfw'
[IO.File]::WriteAllText($backup,'original')
Ensure-ExternalBackup
[IO.File]::WriteAllText($backup,'later')
Ensure-ExternalBackup
if ([IO.File]::ReadAllText((Join-Path $root 'Firewall-Original.wfw')) -ne 'original') { throw 'Baseline overwritten' }
Save-Checkpoint
$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
@{OwnerSid=$sid;AllowPrinting=$true} | ConvertTo-Json | Set-Content $state -Encoding UTF8
Save-Checkpoint
@{OwnerSid=$sid;AllowPrinting=$false} | ConvertTo-Json | Set-Content $state -Encoding UTF8
Save-Checkpoint
if (@(Get-ChildItem $root -Filter 'point-*.wfw').Count -ne 3) { throw 'Missing checkpoint' }
$points = @(Get-ChildItem $root -Filter "point-${sid}_*.json")
if ($points.Count -ne 2) { throw 'Missing profile' }
$flags = @($points | ForEach-Object { (Get-Content $_.FullName -Raw | ConvertFrom-Json).AllowPrinting })
if ($true -notin $flags -or $false -notin $flags) { throw 'Lost settings' }
