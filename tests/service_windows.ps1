#Requires -RunAsAdministrator
# Disposable Windows 11 VM. No existing STPT service, no reboot.
param(
    [Parameter(Mandatory)][string]$Binary,
    [string]$Installer = (Join-Path $PSScriptRoot '..\packaging\windows\service.ps1')
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'session_batch_right_windows.ps1')
if (Get-Service STPT -ErrorAction SilentlyContinue) { throw 'Existing STPT service' }
$id = [Guid]::NewGuid().ToString('N')
$name = 'stpt' + $id.Substring(0,12)
$root = Join-Path $env:SystemDrive "STPT test $id"
$exe = Join-Path $root 'stpt.exe'
$config = Join-Path $root 'server.toml'
$installed = $false
$originalAppData = $env:APPDATA
$user = $null
function Set-TestAccess([string[]]$Options) {
    & icacls.exe @Options | Out-Null
    if ($LASTEXITCODE) { throw 'Cannot secure test directory' }
}
function Test-ConnectionOwner([switch]$Pty) {
    $info = New-Object Diagnostics.ProcessStartInfo
    $info.FileName = $exe
    $mode = if ($Pty) { 'connect' } else { 'exec' }
    $info.Arguments = "$mode $name@127.0.0.1:$port --fingerprint $pin -i `"$key`""
    if (!$Pty) { $info.Arguments += ' --no-shell whoami.exe' }
    $info.UseShellExecute = $false
    $info.RedirectStandardInput = $true
    $info.RedirectStandardOutput = $true
    $info.CreateNoWindow = $true
    $clientProcess = [Diagnostics.Process]::Start($info)
    try {
        $output = $clientProcess.StandardOutput.ReadToEndAsync()
        if ($Pty) {
            $clientProcess.StandardInput.Write("whoami.exe; exit 0`r")
            $clientProcess.StandardInput.Flush()
            $null = $clientProcess.WaitForExit(5000)
        }
        $clientProcess.StandardInput.Close()
        if (!$clientProcess.WaitForExit(15000)) { throw "$mode timed out" }
        if ($clientProcess.ExitCode -or $output.Result -notlike "*$env:COMPUTERNAME\$name*") {
            throw "$mode failed, exit $($clientProcess.ExitCode)"
        }
        Write-Output "$mode verified for $name"
    } finally {
        if (!$clientProcess.HasExited) { $clientProcess.Kill(); $clientProcess.WaitForExit() }
        $clientProcess.Dispose()
    }
}
try {
    $secret = ConvertTo-SecureString ([Guid]::NewGuid().ToString('N')+'Aa1!') -AsPlainText -Force
    $user = New-LocalUser -Name $name -Password $secret
    $sid = $user.SID.Value
    [StptProbeBatchLogon]::SetService($user.SID,$true)
    $cred = [pscredential]::new(".\$name",$secret)
    $null = New-Item -ItemType Directory -Path $root
    Set-TestAccess @($root,'/inheritance:r','/grant:r','*S-1-5-32-544:(OI)(CI)F','*S-1-5-18:(OI)(CI)F',"*$($sid):(OI)(CI)RX")
    Set-TestAccess @($root,'/setowner','*S-1-5-32-544')
    Copy-Item -LiteralPath $Binary -Destination $exe
    $keys = (New-Item -ItemType Directory -Path "$root\keys").FullName
    $client = (New-Item -ItemType Directory -Path "$root\client").FullName
    Set-TestAccess @($client,'/inheritance:r','/grant:r','*S-1-5-32-544:(OI)(CI)F','*S-1-5-18:(OI)(CI)F')
    $env:APPDATA = $client
    $key = Join-Path $client 'key'
    $pub = & $exe keygen -i $key
    if ($LASTEXITCODE) { throw 'keygen failed' }
    [IO.File]::WriteAllLines("$keys\$name",[string[]]$pub)
    $udp = [Net.Sockets.UdpClient]::new([Net.IPEndPoint]::new([Net.IPAddress]::Loopback,0))
    $port = $udp.Client.LocalEndPoint.Port
    $udp.Dispose()
    $settings = @("listen='127.0.0.1:$port'","identity_key='$root\server_key'","authorized_keys='$keys'")
    [IO.File]::WriteAllLines($config,[string[]]$settings)
    $pin = & $exe server --config $config --fingerprint
    if ($LASTEXITCODE) { throw 'fingerprint failed' }
    foreach ($path in @($keys,"$keys\$name",$config,"$root\server_key")) {
        Set-TestAccess @($path,'/setowner','*S-1-5-32-544')
    }
    Set-TestAccess @("$root\server_key",'/grant',"*$($sid):R")
    & $Installer -Binary $exe -Config $config -Credential $cred -Automatic | Out-Null
    $installed = $true
    $svc = Get-CimInstance Win32_Service -Filter "Name='STPT'"
    if ($svc.State -ne 'Stopped' -or $svc.StartMode -ne 'Auto') { throw 'Installation state' }
    [IO.File]::WriteAllText($config,'malformed')
    try { Start-Service STPT } catch { Write-Output 'Invalid configuration rejected' }
    $svc = Get-CimInstance Win32_Service -Filter "Name='STPT'"
    if ($svc.State -ne 'Stopped' -or $svc.ServiceSpecificExitCode -ne 2) {
        throw "Unexpected startup outcome $($svc.State) $($svc.ExitCode) $($svc.ServiceSpecificExitCode)"
    }
    [IO.File]::WriteAllLines($config,[string[]]$settings)
    Start-Service STPT
    Test-ConnectionOwner
    Test-ConnectionOwner -Pty
    [IO.File]::WriteAllLines($config,[string[]]($settings + 'restartable_transport=true'))
    Restart-Service STPT
    Test-ConnectionOwner
    Stop-Service STPT
    $svc = Get-CimInstance Win32_Service -Filter "Name='STPT'"
    if ($svc.State -ne 'Stopped' -or $svc.ExitCode -ne 0) { throw 'Unclean stop' }
    Write-Output 'Auto startup configured, start/restart/stop passed'
} finally {
    $env:APPDATA = $originalAppData
    if ($installed) { & $Installer -Binary $exe -Config $config -Remove }
    if ($user) {
        [StptProbeBatchLogon]::SetService($user.SID,$false)
        $profile = Get-CimInstance Win32_UserProfile -Filter "SID='$sid'"
        if ($profile -and !$profile.Loaded -and !$profile.Special) {
            $profile | Remove-CimInstance
        } elseif ($profile) {
            Write-Warning "Windows still holds $($profile.LocalPath) ($sid). Remove the profile after it unloads."
        }
        Remove-LocalUser -SID $user.SID
    }
    if ($secret) { $secret.Dispose() }
    if ((Test-Path -LiteralPath $root) -and (Resolve-Path -LiteralPath $root).Path -eq $root) {
        Remove-Item -LiteralPath $root -Recurse -Force
    }
}
if (Get-Service STPT -ErrorAction SilentlyContinue) { throw 'Service still registered' }
Write-Output 'RK007 smoke passed'
