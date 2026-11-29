# The transport account owns the DPAPI credential. Only the public argv crosses the logon.
$ErrorActionPreference = 'Stop'
$credential = Import-Clixml -LiteralPath $env:STPT_AUTH_CREDENTIAL
$account = [System.Security.Principal.NTAccount]::new($credential.UserName)
if ($account.Translate([System.Security.Principal.SecurityIdentifier]).Value -ne $env:STPT_AUTH_SID) {
    throw 'Authorization credential SID mismatch'
}
$info = [Diagnostics.ProcessStartInfo]::new()
$info.FileName = $env:STPT_AUTH_IMAGE
$info.Arguments = $env:STPT_AUTH_ARGS
$info.WorkingDirectory = [Environment]::CurrentDirectory
$info.UseShellExecute = $false
$info.RedirectStandardInput = $true
$info.RedirectStandardOutput = $true
$info.WindowStyle = [Diagnostics.ProcessWindowStyle]::Hidden
$info.LoadUserProfile = $false
$parts = $credential.UserName.Split('\')
if ($parts.Length -ne 2 -or $parts[0] -ne [Environment]::MachineName) {
    throw 'Expected COMPUTER\local-user'
}
$info.Domain = $parts[0]
$info.UserName = $parts[1]
$info.Password = $credential.Password
[Console]::InputEncoding = [Text.UTF8Encoding]::new($false)
$child = [Diagnostics.Process]::Start($info)
try {
    $inputs = @([Console]::OpenStandardInput(), $child.StandardOutput.BaseStream)
    $outputs = @($child.StandardInput.BaseStream, [Console]::OpenStandardOutput())
    $buffers = @([byte[]]::new(8192), [byte[]]::new(8192))
    $reads = [Threading.Tasks.Task[]]@($inputs[0].ReadAsync($buffers[0],0,8192), $inputs[1].ReadAsync($buffers[1],0,8192))
    while ($true) {
        $i = [Threading.Tasks.Task]::WaitAny($reads)
        $n = $reads[$i].GetAwaiter().GetResult()
        if ($n -eq 0) { break }
        $outputs[$i].Write($buffers[$i],0,$n)
        $outputs[$i].Flush()
        $reads[$i] = $inputs[$i].ReadAsync($buffers[$i],0,8192)
    }
    $child.StandardInput.Close()
    $child.WaitForExit()
    exit $child.ExitCode
} finally {
    if (!$child.HasExited) { $child.Kill() }
    $child.Dispose()
    $credential.Password.Dispose()
}
