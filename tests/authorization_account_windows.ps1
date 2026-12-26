# Run from interactive elevated Windows PowerShell in Windows Sandbox or a disposable Windows VM.
param([string]$Binary = (Join-Path $PSScriptRoot 'stpt.exe'))
$ErrorActionPreference = 'Stop'
$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {throw 'Elevated PowerShell required'}
$name = 'stpt-' + [Guid]::NewGuid().ToString('N').Substring(0,12)
$root = "$env:SystemDrive\$name"
$created = $false
$oldAppData = $env:APPDATA
function Set-TestAcl([string[]]$options) {
    & icacls.exe @options | Out-Null
    if ($LASTEXITCODE) {throw "icacls failed for $($options[0])"}
}
function Wait-TestServer([Diagnostics.Process]$process) {
    $log = [Text.StringBuilder]::new()
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $port = $authorityPid = $null
    while ($timer.ElapsedMilliseconds -lt 25000) {
        $line = $process.StandardError.ReadLineAsync()
        $remaining = [int][Math]::Max(0,25000 - $timer.ElapsedMilliseconds)
        if (!$line.Wait($remaining)) {break}
        if ($null -eq $line.Result) {throw "Server closed stderr during startup: $log"}
        [void]$log.AppendLine($line.Result)
        if ($line.Result -match 'Authorization service ready pid=(\d+)') {$authorityPid = [int]$Matches[1]}
        if ($line.Result -match 'listening.*127\.0\.0\.1:(\d+)') {$port = [int]$Matches[1]}
        if ($port -and $authorityPid) {
            return [PSCustomObject]@{Port=$port; AuthorityPid=$authorityPid}
        }
    }
    throw "Timed out waiting for Server readiness: $log"
}
try {
    $secret = ConvertTo-SecureString ([Guid]::NewGuid().ToString('N') + 'Aa1!') -AsPlainText -Force
    $user = New-LocalUser -Name $name -Password $secret -Description 'Temporary STPT test'
    $sid = $user.SID.Value
    $cred = [PSCredential]::new("$env:COMPUTERNAME\$name",$secret)
    New-Item -ItemType Directory -Path $root | Out-Null
    $created = $true
    Set-TestAcl @($root,'/inheritance:r','/grant:r','*S-1-5-32-544:(OI)(CI)F','*S-1-5-18:(OI)(CI)F',"*$($sid):(OI)(CI)RX")
    Set-TestAcl @($root,'/setowner','*S-1-5-32-544')
    # The restricted Connection worker also launches this binary. Grant traverse on the
    # fixture root and read/execute only on the binary directory to its Users SID.
    Set-TestAcl @($root,'/grant','*S-1-5-32-545:(X)')
    $bin = (New-Item -ItemType Directory "$root\bin").FullName
    Set-TestAcl @($bin,'/grant','*S-1-5-32-545:(OI)(CI)RX')
    $exe = Join-Path $bin 'stpt.exe'
    Copy-Item -LiteralPath $Binary -Destination $exe
    $runtime = Join-Path (Split-Path -Parent (Resolve-Path $Binary).Path) 'vcruntime140.dll'
    if (Test-Path -LiteralPath $runtime) {Copy-Item -LiteralPath $runtime -Destination $bin}
    $keys = (New-Item -ItemType Directory "$root\keys").FullName
    $env:APPDATA = (New-Item -ItemType Directory "$root\client").FullName
    Set-TestAcl @($env:APPDATA,'/inheritance:r','/grant:r','*S-1-5-32-544:(OI)(CI)F','*S-1-5-18:(OI)(CI)F')
    $account = [Environment]::UserName
    $policy = Join-Path $keys $account
    $keygen = Start-Process $exe -ArgumentList 'keygen' -WorkingDirectory $root -WindowStyle Hidden -Wait -PassThru -RedirectStandardOutput "$root\public.txt" -RedirectStandardError "$root\keygen.log"
    if ($keygen.ExitCode -ne 0) {
        $reason = [IO.File]::ReadAllText("$root\keygen.log").Trim()
        throw ('client key generation failed (exit 0x{0:X8}): {1}' -f $keygen.ExitCode,$reason)
    }
    $pub = [IO.File]::ReadAllText("$root\public.txt").TrimEnd()
    [IO.File]::WriteAllText($policy,$pub + [Environment]::NewLine)
    $config = "$root\server.toml"
    $key = "$root\server_key"
    [IO.File]::WriteAllLines($config,@("identity_key='$key'","authorized_keys='$keys'","authorization_account='$sid'","log_level='debug'"))
    foreach ($path in @($policy,$keys,$config)) {Set-TestAcl @($path,'/setowner','*S-1-5-32-544')}
    $credentialPath = "$root\authorization-$sid.xml"
    $cred | Export-Clixml -LiteralPath $credentialPath
    Set-TestAcl @($credentialPath,'/inheritance:r','/grant:r','*S-1-5-32-544:F','*S-1-5-18:F')
    $fp = & $exe server --config $config --fingerprint
    if ($LASTEXITCODE) {throw 'Server identity setup failed'}
    Set-TestAcl @($key,'/inheritance:r','/grant:r','*S-1-5-32-544:F','*S-1-5-18:F')
    $start = [Diagnostics.ProcessStartInfo]::new($exe, ('server --config "{0}" --listen 127.0.0.1:0' -f $config))
    $start.WorkingDirectory = $root
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardError = $true
    $server = [Diagnostics.Process]::Start($start)
    $ready = Wait-TestServer $server
    $port = $ready.Port
    $remainingLog = $server.StandardError.ReadToEndAsync()
    $authority = Get-CimInstance Win32_Process -Filter "ProcessId=$($ready.AuthorityPid)"
    $actual = (Invoke-CimMethod -InputObject $authority -MethodName GetOwnerSid).Sid
    if ($actual -ne $sid) {throw "Unexpected authority token SID $actual"}
    & $exe sessions "$account@127.0.0.1:$port" --fingerprint $fp
    if ($LASTEXITCODE) {
        $clientExit = $LASTEXITCODE
        if (!$server.HasExited) {$server.Kill(); $server.WaitForExit()}
        $details = if ($remainingLog.Wait(3000)) {$remainingLog.Result} else {'(stderr still open)'}
        throw "Account key lookup or login failed (client exit $clientExit). Server log:`n$details"
    }
    $probe = "$root\probe.ps1"
    @'
param($root,$account)
$ErrorActionPreference='Stop'
foreach ($p in @("$root\server.toml","$root\keys\$account")) {
    if (![IO.File]::ReadAllText($p)) {exit 2}
    try {[IO.File]::Open($p,'Open','Write','ReadWrite').Dispose(); exit 3} catch [UnauthorizedAccessException] {}
}
try {[IO.File]::OpenRead("$root\server_key").Dispose(); exit 4} catch [UnauthorizedAccessException] {}
try {[IO.File]::Open("$root\keys\new",'CreateNew','Write').Dispose(); exit 5} catch [UnauthorizedAccessException] {}
exit 0
'@ | Set-Content -LiteralPath $probe
    $check = Start-Process "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Credential $cred -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-File',$probe,$root,$account) -WorkingDirectory $root -WindowStyle Hidden -Wait -PassThru
    if ($check.ExitCode -ne 0) {throw "ACL probe failed ($($check.ExitCode))"}
    "PASS authorization SID $actual; authenticated login, read-only policy, private key denied"
} finally {
    if ($server -and !$server.HasExited) {$server.Kill(); $server.WaitForExit()}
    $env:APPDATA = $oldAppData
    if ($user) {Remove-LocalUser -SID $user.SID}
    if ($created -and (Resolve-Path -LiteralPath $root).Path -eq (Join-Path ($env:SystemDrive + '\') $name) -and
        !((Get-Item -LiteralPath $root).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        Remove-Item -LiteralPath $root -Recurse -Force
    }
}
