# Run from elevated Windows PowerShell in Windows Sandbox or a disposable Windows VM.
param([string]$Binary = (Join-Path $PSScriptRoot 'stpt.exe'), [string]$TestBinary = (Join-Path $PSScriptRoot 'windows_server.exe'), [ValidateSet('ml-dsa-65','ml-dsa-87')][string]$Algorithm='ml-dsa-65', [switch]$Restartable, [string]$IpcBinary)
$ErrorActionPreference = 'Stop'
$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {throw 'Elevated PowerShell required'}
$name = 'stpt-' + [Guid]::NewGuid().ToString('N').Substring(0,12)
$root = "$env:SystemDrive\$name"
$oldAppData = $env:APPDATA
function Set-TestAcl([string[]]$options) {
    & icacls.exe @options | Out-Null
    if ($LASTEXITCODE) {throw "icacls failed for $($options[0])"}
}
function Wait-TestServer([Diagnostics.Process]$process) {
    $log = [Text.StringBuilder]::new()
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $port = $authorityPid = $transportPid = $null
    while ($timer.ElapsedMilliseconds -lt 25000) {
        $line = $process.StandardError.ReadLineAsync()
        $remaining = [int][Math]::Max(0,25000 - $timer.ElapsedMilliseconds)
        if (!$line.Wait($remaining)) {break}
        if ($null -eq $line.Result) {throw "Server closed stderr during startup: $log"}
        [void]$log.AppendLine($line.Result)
        if ($line.Result -match 'Authorization service ready pid=(\d+)') {$authorityPid = [int]$Matches[1]}
        if ($line.Result -match 'listening.*127\.0\.0\.1:(\d+)') {$port = [int]$Matches[1]}
        if ($line.Result -match 'QUIC transport ready pid=(\d+)') {$transportPid = [int]$Matches[1]}
        if ($port -and $authorityPid -and (!$Restartable -or $transportPid)) {
            return [PSCustomObject]@{Port=$port; AuthorityPid=$authorityPid; TransportPid=$transportPid}
        }
    }
    throw "Timed out waiting for Server readiness: $log"
}
function Start-TestSigner {
    $process = [Diagnostics.Process]::Start($signStart)
    $timer = [Diagnostics.Stopwatch]::StartNew()
    while ($timer.ElapsedMilliseconds -lt 10000) {
        $readyLine = $process.StandardError.ReadLineAsync()
        if (!$readyLine.Wait(10000) -or $null -eq $readyLine.Result) {break}
        if ($readyLine.Result -eq 'TLS signer ready') {return $process}
    }
    if (!$process.HasExited) {$process.Kill(); $process.WaitForExit()}
    throw 'Signer failed to start'
}
function Start-TestClient {
    $client = [Diagnostics.ProcessStartInfo]::new($exe,"sessions $account@127.0.0.1:$port --config $clientConfig --fingerprint $fp")
    $client.UseShellExecute = $false
    $client.CreateNoWindow = $true
    $client.RedirectStandardError = $true
    return [Diagnostics.Process]::Start($client)
}
try {
    $secret = ConvertTo-SecureString ([Guid]::NewGuid().ToString('N') + 'Aa1!') -AsPlainText -Force
    $user = New-LocalUser -Name $name -Password $secret -Description 'Temporary STPT transport'
    $sid = $user.SID.Value
    $cred = [PSCredential]::new("$env:COMPUTERNAME\$name",$secret)
    New-Item -ItemType Directory -Path $root | Out-Null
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
    $account = $name
    $policy = Join-Path $keys $account
    $keygen = Start-Process $exe -ArgumentList 'keygen' -WorkingDirectory $root -WindowStyle Hidden -Wait -PassThru -RedirectStandardOutput "$root\public.txt" -RedirectStandardError "$root\keygen.log"
    if ($keygen.ExitCode -ne 0) {
        $reason = [IO.File]::ReadAllText("$root\keygen.log").Trim()
        throw ('client key generation failed (exit 0x{0:X8}): {1}' -f $keygen.ExitCode,$reason)
    }
    $pub = [IO.File]::ReadAllText("$root\public.txt").TrimEnd()
    [IO.File]::WriteAllText($policy,$pub + [Environment]::NewLine)
    $config = "$root\server.toml"
    $private=(New-Item -ItemType Directory "$root\private").FullName
    Set-TestAcl @($private,'/inheritance:r','/grant:r','*S-1-5-32-544:(OI)(CI)F','*S-1-5-18:(OI)(CI)F')
    $key = "$private\server_key"
    $signerSid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $transportProfile = if ($Algorithm -eq 'ml-dsa-87') { 'enhanced' } else { 'baseline' }
    [IO.File]::WriteAllLines($config,@("restartable_transport=$($Restartable.IsPresent.ToString().ToLowerInvariant())","transport_profile='$transportProfile'","identity_key='$key'","identity_algorithm='$Algorithm'","authorized_keys='$keys'","log_level='debug'",'[tls_signer]',"endpoint='$name'","signer_account='$signerSid'","transport_account='$sid'"))
    foreach ($path in @($policy,$keys,$config)) {Set-TestAcl @($path,'/setowner','*S-1-5-32-544')}
    $fp = & $exe tls-signer --config $config --fingerprint
    if ($LASTEXITCODE) {throw "Signer identity setup failed: $LASTEXITCODE"}
    $signStart = [Diagnostics.ProcessStartInfo]::new($exe, "tls-signer --config $config")
    $signStart.WorkingDirectory=$root
    $signStart.UseShellExecute=$false
    $signStart.CreateNoWindow=$true
    $signStart.RedirectStandardError=$true
    $signer = Start-TestSigner
    $start = [Diagnostics.ProcessStartInfo]::new($exe, ('server --config "{0}" --listen 127.0.0.1:0' -f $config))
    $start.WorkingDirectory = $root
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardError = $true
    $start.Domain=$env:COMPUTERNAME
    $start.UserName=$name
    $start.Password=$cred.Password
    $server = [Diagnostics.Process]::Start($start)
    $ready = Wait-TestServer $server
    $port = $ready.Port
    $remainingLog = $server.StandardError.ReadToEndAsync()
    "Listener ready mode=$($Restartable.IsPresent) port=$port"
    $transport = if ($Restartable) {Get-Process -Id $ready.TransportPid} else {$server}
    foreach ($p in @($signer,$server,$transport)) {
        $actual=(Invoke-CimMethod -InputObject (Get-CimInstance Win32_Process -Filter "ProcessId=$($p.Id)") -MethodName GetOwnerSid).Sid
        $expected=if ($p.Id -eq $signer.Id) {$signerSid} else {$sid}
        if ($actual -ne $expected) {throw "Unexpected process token SID $actual"}
    }
    $clientConfig = "$root/client.toml"
    [IO.File]::WriteAllText($clientConfig,"transport_profile='$transportProfile'")
    & $exe sessions "$account@127.0.0.1:$port" --config $clientConfig --fingerprint $fp
    if ($LASTEXITCODE) {
        $clientExit = $LASTEXITCODE
        if (!$server.HasExited) {$server.Kill(); $server.WaitForExit()}
        $details = if ($remainingLog.Wait(3000)) {$remainingLog.Result} else {'(stderr still open)'}
        throw "Account key lookup or login failed (client exit $clientExit). Server log:`n$details"
    }
    # Run an independent read-open check with the same secondary logon as the server.
    $probe = Join-Path $bin 'key-access.exe'
    Copy-Item -LiteralPath $TestBinary -Destination $probe
    $probeStart = [Diagnostics.ProcessStartInfo]::new($probe, '--exact transport_account_key_access --ignored --nocapture')
    $probeStart.EnvironmentVariables['STPT_TEST_TRANSPORT_SID']=$sid
    $probeStart.RedirectStandardOutput=$true
    $probeStart.RedirectStandardError=$true
    $probeStart.WorkingDirectory=$root
    $probeStart.UseShellExecute=$false
    $probeStart.CreateNoWindow=$true
    $probeStart.Domain=$start.Domain
    $probeStart.UserName=$name
    $probeStart.Password=$cred.Password
    $check=[Diagnostics.Process]::Start($probeStart)
    if (!$check.WaitForExit(15000) -or $check.ExitCode -ne 0) {throw "ACL probe failed ($($check.ExitCode))"}
    $result=$check.StandardOutput.ReadToEnd()
    if (!$result.Contains("transport=$sid key-open=ERROR_ACCESS_DENIED")) {throw 'Missing transport ACL result'}
    if ($IpcBinary) {
        $ipcPath = Join-Path $bin 'ipc.exe'
        Copy-Item -LiteralPath $IpcBinary -Destination $ipcPath
        $probeStart.FileName = $ipcPath
        $probeStart.Arguments = 'windows_transport_signer --ignored --nocapture'
        $probeStart.RedirectStandardInput = $true
        $ipc = [Diagnostics.Process]::Start($probeStart)
        $ipcErrors = $ipc.StandardError.ReadToEndAsync()
        $ipcLog = ''
        do {
            $line = $ipc.StandardOutput.ReadLineAsync()
            if (!$line.Wait(15000)) {throw 'IPC setup timed out'}
            if ($null -eq $line.Result) {throw "IPC probe failed: $ipcLog $($ipcErrors.Result)"}
            $ipcLog += $line.Result
        } until ($line.Result.Contains('RL003 holding signer'))
        if (!$ipcLog.Contains('busy=1 verified=17')) {throw 'Missing saturation result'}
        $waiting = Start-TestClient
        if ($waiting.WaitForExit(500)) {throw 'Client returned while signer was occupied'}
        $ipc.StandardInput.WriteLine('release')
        if (!$ipc.WaitForExit(5000) -or $ipc.ExitCode) {throw 'IPC release failed'}
        if (!$waiting.WaitForExit(15000) -or $waiting.ExitCode) {throw 'Blocked client failed to recover'}
        "IPC PASS busy=1 verified=17 timeout recovered, pending sessions resumed"
    }
    $signer.Kill(); $signer.WaitForExit()
    $fresh = Start-TestClient
    # A silent handshake can consume the full 60 s QUIC idle timeout.
    $failureLog = $fresh.StandardError.ReadToEndAsync()
    if (!$fresh.WaitForExit(75000)) {throw 'Client still running 75 s after signer loss'}
    $failure = $failureLog.Result.Trim()
    if ($fresh.ExitCode -ne 255 -or $failure -notmatch 'transport: timed out' -or $server.HasExited -or $transport.HasExited) {
        throw "Unexpected result after signer loss (exit $($fresh.ExitCode)): $failure"
    }
    "Signer unavailable, client exit=$($fresh.ExitCode) $failure"
    $signer = Start-TestSigner
    $owner = Invoke-CimMethod -InputObject (Get-CimInstance Win32_Process -Filter "ProcessId=$($signer.Id)") -MethodName GetOwnerSid
    if ($owner.Sid -ne $signerSid) {throw 'Restarted signer SID changed'}
    $recovery = Start-TestClient
    if (!$recovery.WaitForExit(15000) -or $recovery.ExitCode -or $server.HasExited -or $transport.HasExited) {throw 'Recovery on original listener failed'}
    "PASS $Algorithm restartable=$($Restartable.IsPresent) signer=$signerSid transport=$sid port=$port authenticated QUIC, key denied, signer loss refused, restart recovered"
} finally {
    foreach ($p in @($fresh,$check,$signer,$waiting,$ipc,$recovery)) {if ($p -and !$p.HasExited) {$p.Kill(); $p.WaitForExit()}}
    if ($server -and !$server.HasExited) {$server.Kill(); $server.WaitForExit()}
    $env:APPDATA = $oldAppData
    if ($user) {Remove-LocalUser -SID $user.SID}
    if ((Test-Path -LiteralPath $root) -and (Resolve-Path -LiteralPath $root).Path -eq (Join-Path $env:SystemDrive\ $name)) {
        Remove-Item -Recurse -Force -LiteralPath $root
    }
}
