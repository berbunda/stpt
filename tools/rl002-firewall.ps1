# Read-only Windows firewall snapshot for a single RL002 CLI payload.
param(
    [Parameter(Mandatory)][string]$Payload,
    [Parameter(Mandatory)]
    [ValidateSet('before', 'Windows-baseline', 'Windows-enhanced', 'Debian-baseline', 'Debian-enhanced', 'after')]
    [string]$Tag
)

$ErrorActionPreference = 'Stop'
$directory = (Resolve-Path -LiteralPath $Payload).Path
$exe = Join-Path $directory 'stpt.exe'
$output = Join-Path $directory "fw-$Tag.json"
if (Test-Path -LiteralPath $output) { throw "Snapshot already exists: $output" }

$profiles = Get-NetFirewallProfile -PolicyStore ActiveStore
$active = Get-NetConnectionProfile
$apps = Get-NetFirewallApplicationFilter -PolicyStore ActiveStore |
    Where-Object { $_.Program -eq $exe }
$rules = foreach ($app in $apps) {
    foreach ($rule in ($app | Get-NetFirewallRule)) {
        [ordered]@{
            protocol = [string]($rule | Get-NetFirewallPortFilter).Protocol
            direction = [string]$rule.Direction
            enabled = [string]$rule.Enabled
            action = [string]$rule.Action
            profiles = [string]$rule.Profile
        }
    }
}
$snapshot = [ordered]@{
    time = (Get-Date).ToString('o')
    exe = $exe
    sha256 = (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash.ToLowerInvariant()
    service = [string](Get-Service MpsSvc).Status
    networks = @($active | ForEach-Object { [string]$_.NetworkCategory })
    profiles = @($profiles | ForEach-Object {
        [ordered]@{
            name = $_.Name
            enabled = [string]$_.Enabled
            inbound = [string]$_.DefaultInboundAction
            outbound = [string]$_.DefaultOutboundAction
        }
    })
    rules = @($rules | Where-Object { $null -ne $_ })
}
$snapshot | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $output -Encoding utf8
