# Native prerequisite for the RJ001 Session broker. Run elevated in a disposable Windows guest.
# Neither account is logged on interactively. Task Scheduler obtains both tokens through S4U.
#Requires -RunAsAdministrator
$ErrorActionPreference = 'Stop'
$tasks = @()
$users = @()
$seen = @()
try {
    foreach ($index in 1,2) {
        $name = 'stpt-' + [Guid]::NewGuid().ToString('N').Substring(0,12)
        $secret = ConvertTo-SecureString ([Guid]::NewGuid().ToString('N') + 'aA1!') -AsPlainText -Force
        try {
            $user = New-LocalUser -Name $name -Password $secret
            $users += $user
        } finally {
            $secret.Dispose()
        }
        $marker = [Guid]::NewGuid().ToString('N')
        $argsLine = "-NoProfile -NonInteractive -Command `"Start-Sleep -Seconds 45 # $marker`""
        $action = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument $argsLine
        $principal = New-ScheduledTaskPrincipal -UserId "$env:COMPUTERNAME\$name" -LogonType S4U -RunLevel Limited
        Register-ScheduledTask -TaskName $name -Action $action -Principal $principal | Out-Null
        $tasks += $name
        Start-ScheduledTask -TaskName $name
        $timer = [Diagnostics.Stopwatch]::StartNew()
        do {
            $process = Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" |
                Where-Object { $_.CommandLine -like "*$marker*" }
            if ($process) {break}
            Start-Sleep -Milliseconds 150
        } while ($timer.Elapsed.TotalSeconds -lt 20)
        if (@($process).Count -ne 1 -or !$process) {
            $result = (Get-ScheduledTaskInfo -TaskName $name).LastTaskResult
            throw ('S4U process missing for {0}, task result 0x{1:X8}' -f $name,$result)
        }
        $owner = Invoke-CimMethod -InputObject $process -MethodName GetOwnerSid
        if ($owner.ReturnValue -ne 0 -or $owner.Sid -ne $user.SID.Value) {throw "Unexpected token for $name"}
        $seen += $owner.Sid
    }
    if ($seen[0] -eq $seen[1]) {throw 'Expected distinct SIDs'}
    "PASS S4U process tokens $($seen -join ', ')"
} finally {
    foreach ($task in $tasks) {
        Stop-ScheduledTask -TaskName $task -ErrorAction Continue
        Unregister-ScheduledTask -TaskName $task -Confirm:$false -ErrorAction Continue
    }
    foreach ($user in $users) {Remove-LocalUser -SID $user.SID -ErrorAction Continue}
}
