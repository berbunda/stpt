# The elevated fixture drives the fault while Server and Account tokens remain unchanged.
$ErrorActionPreference = 'Stop'
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class TransportFault {
    [DllImport("ntdll.dll")] public static extern int NtSuspendProcess(IntPtr process);
    [DllImport("ntdll.dll")] public static extern int NtResumeProcess(IntPtr process);
}
"@

function Test-PortAvailable {
    $udp = [Net.Sockets.UdpClient]::new([Net.Sockets.AddressFamily]::InterNetworkV6)
    try {
        $udp.Client.DualMode = $true
        $udp.Client.ExclusiveAddressUse = $true
        $udp.Client.Bind([Net.IPEndPoint]::new([Net.IPAddress]::IPv6Any, [int]$env:STPT_TEST_PORT))
        return $true
    } catch [Net.Sockets.SocketException] {
        if ($_.Exception.NativeErrorCode -notin 10013,10048) { throw }
        return $false
    } finally { $udp.Dispose() }
}

function Get-PinnedProcess([int]$id, [string]$sid) {
    $p = Get-Process -Id $id
    $null = $p.Handle
    $instance = Get-CimInstance Win32_Process -Filter "ProcessId=$id"
    if ((Invoke-CimMethod -InputObject $instance -MethodName GetOwnerSid).Sid -ne $sid) {
        throw "Unexpected owner of $($instance.Name) PID $id (expected $sid)"
    }
    return $p
}

$root = Split-Path (Split-Path $env:STPT_TEST_BINARY)
$log = Get-Content -LiteralPath (Join-Path $root 'transport-temp/server.log') -Raw
$supervisor = Get-PinnedProcess $env:STPT_TEST_SUPERVISOR_PID $env:STPT_TEST_BROKER_SID
$ready = [regex]::Matches($log, 'QUIC transport ready pid=(\d+)')
if (!$ready.Count) { throw 'No ready transport' }
$transport = Get-PinnedProcess ($ready.Item($ready.Count - 1).Groups[1].Value) $env:STPT_TEST_NETWORK_SID
$sessions = $env:STPT_CRASH_SESSIONS.Split(' ')
$shells = $env:STPT_CRASH_SHELLS.Split(' ')
$owners = @($env:STPT_TEST_OWNER_SID, $env:STPT_TEST_FOREIGN_SID)
$authorization = [regex]::Match($log, 'Authorization service ready pid=(\d+)')
if (!$authorization.Success) { throw 'No authorization service' }
$authProcess = Get-PinnedProcess ($authorization.Groups[1].Value) $env:STPT_TEST_BROKER_SID
$tracked = @($transport, $authProcess)
$brokers = @()
for ($i = 0; $i -lt 2; $i++) {
    $match = [regex]::Match($log, "Session OS broker ready session=$($sessions[$i]) .*?leader=(\d+) pid=(\d+)")
    if (!$match.Success) { throw "Missing ready broker for Session $($sessions[$i])" }
    $tracked += Get-PinnedProcess ($shells[$i]) ($owners[$i])
    $brokers += Get-PinnedProcess ($match.Groups[2].Value) $env:STPT_TEST_BROKER_SID
}
if (Test-PortAvailable) { throw 'Listener was free before the fault' }
$tracked += $brokers
$suspended = $false
try {
    switch ($env:STPT_TEST_FAULT) {
        'supervisor' {
            if ([TransportFault]::NtSuspendProcess($transport.Handle) -ne 0) { throw 'Transport suspension failed' }
            $suspended = $true
            $transport.Refresh()
            $threads = @($transport.Threads)
            if (!$threads.Count -or @($threads | Where-Object { $_.ThreadState -ne 'Wait' -or $_.WaitReason -ne 'Suspended' }).Count) {
                throw 'Not every transport thread was suspended'
            }
            $supervisor.Kill()
        }
        'broker' { $brokers[0].Kill() }
        'authorization' { $authProcess.Kill() }
        default { throw "Unknown fault $env:STPT_TEST_FAULT" }
    }
    $clock = [Diagnostics.Stopwatch]::StartNew()
    foreach ($p in @($supervisor) + $tracked) {
        if (!$p.WaitForExit([int][Math]::Max(0, 10000 - $clock.ElapsedMilliseconds))) {
            throw "Process $($p.Id) survived $env:STPT_TEST_FAULT loss"
        }
    }
    if (!(Test-PortAvailable)) { throw 'Port remained occupied after service loss' }
    Write-Output "Fault=$env:STPT_TEST_FAULT supervisor=$($supervisor.Id) transport=$($transport.Id) authorization=$($authProcess.Id) brokers=$($brokers.Id -join ',') shells=$($shells -join ',') exited; UDP/$env:STPT_TEST_PORT released."
} finally {
    if ($suspended -and !$transport.HasExited) { [void][TransportFault]::NtResumeProcess($transport.Handle) }
}
