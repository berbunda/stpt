# Native prerequisite for the RJ001 Session broker. Run elevated in a disposable Windows guest.
# Neither account is logged on interactively. Task Scheduler obtains both tokens through S4U.
#Requires -RunAsAdministrator
$ErrorActionPreference = 'Stop'
$tasks = @()
$users = @()
$seen = @()
$scheduler = New-Object -ComObject 'Schedule.Service'
$scheduler.Connect()
$folder = $scheduler.GetFolder('\')
try {
    foreach ($index in 1,2) {
        $name = 'stpt-' + [Guid]::NewGuid().ToString('N').Substring(0,12)
        $secret = ConvertTo-SecureString ([Guid]::NewGuid().ToString('N') + 'aA1!') -AsPlainText -Force
        try {
            $user = New-LocalUser -Name $name -Password $secret -ErrorAction Stop
            $users += $user
            $marker = [Guid]::NewGuid().ToString('N')
            $account = "$env:COMPUTERNAME\$name"
            $definition = $scheduler.NewTask(0)
            $definition.Principal.UserId = $account
            $definition.Principal.LogonType = 2 # TASK_LOGON_S4U
            $definition.Principal.RunLevel = 0 # TASK_RUNLEVEL_LUA
            $action = $definition.Actions.Create(0) # TASK_ACTION_EXEC
            $action.Path = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
            $action.Arguments = "-NoProfile -NonInteractive -Command `"Start-Sleep -Seconds 45 # $marker`""
            # Cross-account registration by an administrator requires the new user's
            # credential once. S4U remains the task logon type at registration and run.
            $credential = [PSCredential]::new($account, $secret)
            try {
                $registered = $folder.RegisterTaskDefinition($name, $definition, 2,
                    $account, $credential.GetNetworkCredential().Password, 2, $null)
            } catch {
                $cause = $_.Exception.GetBaseException()
                throw ('S4U registration for {0} failed (0x{1:X8}): {2}' -f $account,$cause.HResult,$cause.Message)
            }
            $tasks += $name
        } finally {
            $credential = $null
            $secret.Dispose()
        }
        if ($registered.Definition.Principal.LogonType -ne 2) {throw "Unexpected task logon type for $name"}
        # A successful launch must also work after the registration password expires.
        $replacement = ConvertTo-SecureString ([Guid]::NewGuid().ToString('N') + 'aA1!') -AsPlainText -Force
        try {
            Set-LocalUser -SID $user.SID -Password $replacement -ErrorAction Stop
        } finally {
            $replacement.Dispose()
        }
        $null = $registered.Run($null)
        $timer = [Diagnostics.Stopwatch]::StartNew()
        do {
            $process = Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" |
                Where-Object { $_.CommandLine -like "*$marker*" }
            if ($process) {break}
            Start-Sleep -Milliseconds 150
        } while ($timer.Elapsed.TotalSeconds -lt 20)
        if (@($process).Count -ne 1 -or !$process) {
            $result = $folder.GetTask($name).LastTaskResult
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
