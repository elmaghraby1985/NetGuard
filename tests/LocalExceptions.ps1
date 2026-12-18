$ErrorActionPreference = 'Stop'
$prefix = 'test-'
$rules = [System.Collections.ArrayList]::new()
function Log {}
# Extract only the two functions, without executing the firewall engine entry point.
$ast = [scriptblock]::Create((Get-Content "$PSScriptRoot/../FirewallEngine.ps1" -Raw -Encoding UTF8)).Ast
foreach ($node in $ast.FindAll({
    param($n)
    $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -in @('Add-Allow','Add-LocalExceptions')
}, $true)) {
    . ([scriptblock]::Create($node.Extent.Text))
}
# Capture the splatted firewall parameters instead of calling NetSecurity.
function New-NetFirewallRule {
    param($Name,$DisplayName,$Group,$PolicyStore,$Enabled,$Profile,$Action,$Direction,$Program,$Protocol,$RemoteAddress,$Service,$LocalPort,$RemotePort,$ErrorAction)
    [void]$rules.Add($PSBoundParameters)
}
foreach ($cfg in @(@{}, @{AllowPrinting=$true}, @{AllowRdp=$true}, @{AllowPrinting=$true;AllowRdp=$true})) {
    $rules.Clear()
    $ids = @(Add-LocalExceptions $cfg)
    $expected = @()
    if ($cfg.AllowPrinting) { $expected += '9100','631','515' }
    if ($cfg.AllowRdp) { $expected += 'TCP','UDP' }
    if ($ids.Count -ne $expected.Count -or $rules.Count -ne $expected.Count) { throw 'Unexpected count' }
    foreach ($r in $rules) {
        if ($r.Name -notin $ids -or $r.RemoteAddress -ne 'LocalSubnet' -or ($r.Profile -join ',') -ne 'Domain,Private') { throw 'Invalid scope' }
        if ($r.Service -eq 'Spooler' -and $r.Direction -eq 'Outbound' -and $r.Protocol -eq 'TCP' -and !$r.LocalPort -and $r.Program -like '*\spoolsv.exe') {
            $key = $r.RemotePort
        } elseif ($r.Service -eq 'TermService' -and $r.Direction -eq 'Inbound' -and $r.LocalPort -eq '3389' -and !$r.RemotePort -and $r.Program -like '*\svchost.exe') {
            $key = $r.Protocol
        } else { throw 'Wrong rule' }
        if ($key -notin $expected) { throw 'Unexpected port or protocol' }
        $expected = @($expected | Where-Object { $_ -ne $key })
    }
}
