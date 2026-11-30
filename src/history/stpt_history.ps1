# Dot-source in the Session leader. Call from the editor after submission only.
function Send-StptHistoryLine {
    param([string]$Line, $Submitted, $HistoryAllowed, $AllInputEchoed)
    # A nonempty string such as 'false' converts to true in PowerShell.
    if ($Submitted -isnot [bool] -or !$Submitted -or
        $HistoryAllowed -isnot [bool] -or !$HistoryAllowed -or
        $AllInputEchoed -isnot [bool] -or !$AllInputEchoed -or
        $Line.Length -lt 1 -or $Line.Length -gt 4096) { return $false }
    $pipe = $null
    try {
        $enc = [Text.UTF8Encoding]::new($false, $true)
        $data = $enc.GetBytes($Line)
        if ($data.Length -gt 4096) { return $false }
        $name = $env:STPT_HISTORY_ENDPOINT
        if ($name -notmatch '^\\\\\.\\pipe\\(stpt-history-[a-f0-9]{32})$') { return $false }
        $pipeName = $Matches[1]
        if (!('StptHistoryPipe' -as [type])) {
            Add-Type -TypeDefinition @"
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
public static class StptHistoryPipe {
    [DllImport("kernel32.dll")]
    public static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe, out uint pid);
}
"@
        }
        $pipe = [IO.Pipes.NamedPipeClientStream]::new('.', $pipeName,
            [IO.Pipes.PipeAccessRights]::ReadWrite, [IO.Pipes.PipeOptions]::Asynchronous,
            [Security.Principal.TokenImpersonationLevel]::Anonymous,
            [IO.HandleInheritability]::None)
        $pipe.Connect(2000)
        [uint32]$serverProcess = 0
        if (![StptHistoryPipe]::GetNamedPipeServerProcessId($pipe.SafePipeHandle, [ref]$serverProcess) -or
            $serverProcess -ne [uint32]$env:STPT_HISTORY_SERVER_PID) { return $false }
        $packet = [byte[]]::new(3 + $data.Length)
        $packet[0] = 7
        $packet[1] = $data.Length -shr 8
        $packet[2] = $data.Length -band 255
        $data.CopyTo($packet, 3)
        if (!$pipe.WriteAsync($packet,0,$packet.Length).Wait(2000)) { return $false }
        $ack = [byte[]]::new(1)
        $read = $pipe.ReadAsync($ack,0,1)
        if (!$read.Wait(2000) -or $read.Result -ne 1) { return $false }
        $pipe.WriteByte(0)
        return $ack[0] -eq 1
    } catch { return $false } finally { if ($null -ne $pipe) { $pipe.Dispose() } }
}
