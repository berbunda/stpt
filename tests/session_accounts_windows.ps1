# Run inside an elevated disposable Windows VM with stpt.exe and the windows_server test binary.
# -ServiceLoss exercises two service failures and authenticated restart on the same port.
param([Parameter(Mandatory)][string]$Binary,[Parameter(Mandatory)][string]$TestBinary,[switch]$ServiceLoss,[switch]$AccountAccess,[switch]$AuditLoss,[uint16]$ListenPort=0)
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'session_batch_right_windows.ps1')
$root=Join-Path $env:SystemDrive ('stpt-session-'+[Guid]::NewGuid().ToString('N'))
$users=@()
$tasks=@()
$granted=@()
$collectors=@()
$scheduler=New-Object -ComObject 'Schedule.Service'
$scheduler.Connect()
$folder=$scheduler.GetFolder('\')
function Set-AclForFixture([string[]]$options) {
    & icacls.exe @options | Out-Null
    if($LASTEXITCODE){throw 'Failed to protect test files'}
}
try {
    $transportName='stpt-'+[Guid]::NewGuid().ToString('N').Substring(0,12)
    $transportSecret=ConvertTo-SecureString ([Guid]::NewGuid().ToString('N')+'Aa1!') -AsPlainText -Force
    $transportUser=New-LocalUser -Name $transportName -Password $transportSecret
    $users+=$transportUser
    $transport=$transportUser.SID.Value
    $null=New-Item -ItemType Directory -Path $root
    Set-AclForFixture @($root,'/inheritance:r','/grant:r','*S-1-5-32-544:(OI)(CI)F','*S-1-5-18:(OI)(CI)F','*S-1-5-32-545:(X)')
    Set-AclForFixture @($root,'/setowner','*S-1-5-32-544')
    Set-AclForFixture @($root,'/grant',"*${transport}:RX")
    $bin=(New-Item -ItemType Directory "$root/bin").FullName
    Set-AclForFixture @($bin,'/grant','*S-1-5-32-545:(OI)(CI)RX')
    $exe=Join-Path $bin 'stpt.exe'
    Copy-Item -LiteralPath $Binary -Destination $exe
    $env:STPT_TEST_BINARY=$exe
    $env:STPT_TEST_CLIENT_HOME=(New-Item -ItemType Directory "$root/client").FullName
    $runtime=Join-Path (Split-Path -Parent $Binary) 'vcruntime140.dll'
    if(Test-Path -LiteralPath $runtime){Copy-Item -LiteralPath $runtime -Destination $bin}
    $keys=(New-Item -ItemType Directory "$root/keys").FullName
    Set-AclForFixture @($keys,'/grant',"*${transport}:(OI)(CI)RX")
    $audit=(New-Item -ItemType Directory "$root/audit").FullName
    Set-AclForFixture @($audit,'/inheritance:r','/grant:r','*S-1-5-32-544:(OI)(CI)F','*S-1-5-18:(OI)(CI)F')
    Set-AclForFixture @($audit,'/setowner','*S-1-5-32-544')
    $netName='stpt-'+[Guid]::NewGuid().ToString('N').Substring(0,12)
    $netPassword=ConvertTo-SecureString ([Guid]::NewGuid().ToString('N')+'Aa1!') -AsPlainText -Force
    try {
        $netUser=New-LocalUser -Name $netName -Password $netPassword
        $users+=$netUser
        $net=$netUser.SID.Value
        $env:STPT_TEST_NETWORK_SID=$net
        $env:STPT_TEST_BROKER_SID=$transport
        [StptProbeBatchLogon]::Set($netUser.SID,$true)
        $granted+=$netUser.SID
        Set-AclForFixture @($root,'/grant',"*${net}:RX")
        $task=$scheduler.NewTask(0)
        $task.Settings.DisallowStartIfOnBatteries=$false
        $task.Settings.StopIfGoingOnBatteries=$false
        $task.Settings.ExecutionTimeLimit='PT0S'
        $task.Settings.MultipleInstances=0
        $task.Principal.UserId="$env:COMPUTERNAME\$netName"
        $task.Principal.LogonType=2
        $task.Principal.RunLevel=0
        $action=$task.Actions.Create(0)
        $action.Path=$exe
        $action.Arguments='__stpt-transport-s4u '+$transport+' $(Arg0) "'+$root+'\server.toml"'
        $credential=[PSCredential]::new($task.Principal.UserId,$netPassword)
        $taskName="STPT-Network-$net"
        $acl="D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGX;;;$transport)"
        $null=$folder.RegisterTaskDefinition($taskName,$task,2,$credential.UserName,$credential.GetNetworkCredential().Password,2,$acl)
        $tasks+=$taskName
    } finally {$credential=$null;$netPassword.Dispose()}
    $settings=@("restartable_transport=true","transport_account='$net'","identity_key='$root/server_key'","authorized_keys='$keys'","log_level='debug'","[windows_session_accounts]")
    foreach($role in 'OWNER','FOREIGN'){
        $name='stpt-'+[Guid]::NewGuid().ToString('N').Substring(0,12)
        $secret=ConvertTo-SecureString ([Guid]::NewGuid().ToString('N')+'Aa1!') -AsPlainText -Force
        try {
            $user=New-LocalUser -Name $name -Password $secret
            $users+=$user
            $sid=$user.SID.Value
            [StptProbeBatchLogon]::Set($user.SID,$true)
            $granted+=$user.SID
            $task=$scheduler.NewTask(0)
            $task.Settings.MultipleInstances=0 # Parallel
            $task.Settings.DisallowStartIfOnBatteries=$false
            $task.Settings.StopIfGoingOnBatteries=$false
            $task.Settings.ExecutionTimeLimit='PT0S'
            $task.Principal.UserId="$env:COMPUTERNAME\$name"
            $task.Principal.LogonType=2
            $task.Principal.RunLevel=0
            $action=$task.Actions.Create(0)
            $action.Path=$exe
            $action.Arguments='__stpt-session-s4u '+$transport+' $(Arg0)'
            $credential=[PSCredential]::new($task.Principal.UserId,$secret)
            $taskName="STPT-Session-$sid"
            $acl="D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGX;;;$transport)"
            $null=$folder.RegisterTaskDefinition($taskName,$task,2,$credential.UserName,$credential.GetNetworkCredential().Password,2,$acl)
            $tasks+=$taskName
        } finally {$credential=$null;$secret.Dispose()}
        $key="$root/$role.key"
        $pub=& $exe keygen -i $key
        if($LASTEXITCODE){throw 'keygen failed'}
        [IO.File]::WriteAllText("$keys/$name",($pub -join [Environment]::NewLine)+[Environment]::NewLine)
        [Environment]::SetEnvironmentVariable("STPT_TEST_$role",$name)
        [Environment]::SetEnvironmentVariable("STPT_TEST_${role}_SID",$sid)
        [Environment]::SetEnvironmentVariable("STPT_TEST_${role}_KEY",$key)
        $settings+="'$name'='$sid'"
    }
    $config="$root/server.toml"
    $accounts="['$env:STPT_TEST_OWNER','$env:STPT_TEST_FOREIGN']"
    $settings+=@('[audit]','mandatory=true','[history]',"disclosed_collect_accounts=$accounts","read_accounts=$accounts")
    [IO.File]::WriteAllLines($config,$settings)
    $env:STPT_TEST_FINGERPRINT=(& $exe server --config $config --fingerprint)
    if($LASTEXITCODE){throw 'fingerprint failed'}
    foreach($path in $config,"$root/server_key") {
        Set-AclForFixture @($path,'/setowner','*S-1-5-32-544')
        Set-AclForFixture @($path,'/grant',"*${net}:R")
        if($path -eq $config){Set-AclForFixture @($path,'/grant',"*${transport}:R")}
    }
    # A batch logon gives the transport and its PowerShell children their own
    # noninteractive Windows desktop, including when the fixture is run over SSH.
    $transportTemp=(New-Item -ItemType Directory "$root/transport-temp").FullName
    Set-AclForFixture @($transportTemp,'/grant',"*${transport}:(OI)(CI)F")
    $serverLog="$transportTemp/server.log"
    $portFile=Join-Path $bin 'listen-port'
    [IO.File]::WriteAllText($portFile,[string]$ListenPort)
    $wrapper=Join-Path $bin 'start-transport.ps1'
    [IO.File]::WriteAllLines($wrapper,@(
        'param($exe,$config,$log)',
        '$port=[IO.File]::ReadAllText((Join-Path $PSScriptRoot "listen-port"))',
        '$start=[Diagnostics.ProcessStartInfo]::new($exe,"server --config $config --listen 127.0.0.1:${port}")',
        '$start.UseShellExecute=$false; $start.CreateNoWindow=$true; $start.RedirectStandardError=$true',
        '$server=[Diagnostics.Process]::Start($start)',
        '$file=[IO.File]::Open($log,"CreateNew","Write","ReadWrite")',
        'try {$writer=[IO.StreamWriter]::new($file); $writer.AutoFlush=$true; while ($null -ne ($line=$server.StandardError.ReadLine())) {$writer.WriteLine($line)}; $server.WaitForExit()} finally {$file.Dispose()}'
    ))
    [StptProbeBatchLogon]::Set($transportUser.SID,$true)
    $granted+=$transportUser.SID
    $task=$scheduler.NewTask(0)
    $task.Settings.DisallowStartIfOnBatteries=$false
    $task.Settings.StopIfGoingOnBatteries=$false
    $task.Principal.UserId="$env:COMPUTERNAME\$transportName"
    $task.Principal.LogonType=2
    $action=$task.Actions.Create(0)
    $action.Path="$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
    $action.Arguments="-NoProfile -NonInteractive -ExecutionPolicy Bypass -File $wrapper $exe $config $serverLog"
    $credential=[PSCredential]::new($task.Principal.UserId,$transportSecret)
    $taskName="STPT-Transport-$transport"
    $registered=$folder.RegisterTaskDefinition($taskName,$task,2,$credential.UserName,$credential.GetNetworkCredential().Password,2,$null)
    $tasks+=$taskName
    $generations=if($ServiceLoss){@('broker','authorization','replacement')}else{@('standard')}
    foreach($generation in $generations) {
        $server=$null
        $null=$registered.Run($null)
        $clock=[Diagnostics.Stopwatch]::StartNew()
        $env:STPT_TEST_PORT=$null
        $started=@{}
        while($clock.Elapsed.TotalSeconds -lt 50) {
            if(!$server){
                $instance=Get-CimInstance Win32_Process -Filter "Name='stpt.exe'" | Where-Object {
                    $_.ExecutablePath -eq $exe -and $_.CommandLine -match '\sserver\s' -and $_.CommandLine.Contains($config)
                } | Select-Object -First 1
                if($instance -and (Invoke-CimMethod -InputObject $instance -MethodName GetOwnerSid).Sid -eq $transport){
                    $server=[Diagnostics.Process]::GetProcessById($instance.ProcessId)
                    $null=$server.Handle
                }
            }
            if($server){
                $startupLog=Get-Content -LiteralPath $serverLog -Raw -ErrorAction SilentlyContinue
                if($server.HasExited){throw "Server exited: $startupLog"}
                foreach($role in 'audit','history'){
                    if(!$started[$role] -and $startupLog -match "waiting for local $role collector"){
                        $arguments=@("$role-collector",'--server-pid',$server.Id)
                        if($role -eq 'audit'){$arguments+=@('--directory',$audit)}
                        $collectors+=Start-Process $exe -ArgumentList $arguments -WindowStyle Hidden -PassThru -RedirectStandardError "$root/$role-$generation.log"
                        if($role -eq 'audit'){$auditCollector=$collectors[-1]}
                        $started[$role]=$true
                    }
                }
                if($startupLog -match 'listening.*127\.0\.0\.1:(\d+)'){$env:STPT_TEST_PORT=$matches[1];break}
            }
            Start-Sleep -Milliseconds 100
        }
        if(!$env:STPT_TEST_PORT){throw "Server readiness failed: $startupLog"}
        $env:STPT_TEST_SUPERVISOR_PID=[string]$server.Id
        if(!$ServiceLoss){break}
        if($generation -eq 'broker'){
            $originalPort=$env:STPT_TEST_PORT
            [IO.File]::WriteAllText($portFile,$originalPort)
        } elseif($env:STPT_TEST_PORT -ne $originalPort){throw 'Replacement port changed'}
        if($generation -ne 'broker'){
            $destination="$($env:STPT_TEST_OWNER)@127.0.0.1:$originalPort"
            $appDataBeforeExec=$env:APPDATA
            try {
                $env:APPDATA=$env:STPT_TEST_CLIENT_HOME
                $reply=& $exe exec $destination --fingerprint $env:STPT_TEST_FINGERPRINT --identity $env:STPT_TEST_OWNER_KEY --no-shell cmd.exe /d /c echo replacement-ready
                if($LASTEXITCODE -or ($reply -join '').Trim() -ne 'replacement-ready'){throw 'Replacement authenticated exec failed'}
            } finally {$env:APPDATA=$appDataBeforeExec}
            Write-Output "Replacement supervisor $($server.Id) authenticated exec on UDP/$originalPort"
        }
        if($generation -eq 'replacement'){break}
        $test=if($generation -eq 'broker'){'s4u_session_broker_loss'}else{'s4u_authorization_service_loss'}
        & $TestBinary --exact $test --ignored --nocapture
        if($LASTEXITCODE){throw "S4U $generation loss failed"}
        $clock.Restart()
        while($registered.State -eq 4){
            if($clock.Elapsed.TotalSeconds -gt 10){throw 'Previous supervisor task still active'}
            Start-Sleep -Milliseconds 100
        }
        foreach($collector in $collectors){
            if(!$collector.WaitForExit(10000)){throw "Collector $($collector.Id) survived $generation loss"}
        }
        $remaining=@(Get-CimInstance Win32_Process -Filter "Name='stpt.exe'" | Where-Object { $_.ExecutablePath -eq $exe })
        if($remaining.Count){throw "Fixture processes survived $generation loss: $($remaining.ProcessId -join ',')"}
        Move-Item -LiteralPath $serverLog -Destination "$serverLog.$generation"
    }
    if($ServiceLoss){return}
    if($AuditLoss){
        $effects=(New-Item -ItemType Directory "$root/effects").FullName
        Set-AclForFixture @($effects,'/grant',"*${env:STPT_TEST_OWNER_SID}:(OI)(CI)M")
        $marker=Join-Path $effects 'marker'
        $destination="$($env:STPT_TEST_OWNER)@127.0.0.1:$env:STPT_TEST_PORT"
        $appDataBeforeExec=$env:APPDATA
        try {
            $env:APPDATA=$env:STPT_TEST_CLIENT_HOME
            $arguments=@('exec',$destination,'--fingerprint',$env:STPT_TEST_FINGERPRINT,'--identity',$env:STPT_TEST_OWNER_KEY,"[IO.File]::WriteAllText('$marker','ok')")
            & $exe @arguments
            if($LASTEXITCODE -or [IO.File]::ReadAllText($marker) -ne 'ok'){throw 'Baseline exec failed'}
            Remove-Item -LiteralPath $marker
            $auditCollector.Kill()
            if(!$auditCollector.WaitForExit(5000)){throw 'Audit collector still running'}
            & $exe @arguments
            if($LASTEXITCODE -ne 255 -or (Test-Path -LiteralPath $marker) -or $server.HasExited){throw 'Expected refusal before command execution'}
            Write-Output "PASS mandatory audit: baseline marker created, collector $($auditCollector.Id) stopped, fresh exec refused, marker absent"
        } finally {$env:APPDATA=$appDataBeforeExec}
        return
    }
    if($AccountAccess){
        if($startupLog -notmatch 'Authorization service ready[^\r\n]*?pid=(\d+)'){throw 'Authorization PID missing'}
        $env:STPT_TEST_AUTH_PID=$matches[1]
        $auth=Get-Process -Id $env:STPT_TEST_AUTH_PID
        try {
            $null=$auth.Handle
            $instance=Get-CimInstance Win32_Process -Filter "ProcessId=$($auth.Id)"
            $sid=(Invoke-CimMethod -InputObject $instance -MethodName GetOwnerSid).Sid
            if($sid -ne $transport -or $sid -eq $env:STPT_TEST_OWNER_SID -or $instance.ExecutablePath -ne $exe){throw 'Unexpected authorization service identity'}
            Write-Output "Authorization service PID=$($auth.Id) SID=$sid"
            & $TestBinary --exact s4u_account_service_access --ignored --nocapture
            if($LASTEXITCODE -or $auth.HasExited){throw 'Session Account access check failed'}
        } finally {$auth.Dispose()}
        return
    }
    & $TestBinary --exact two_windows_accounts_cannot_attach_to_each_others_retained_sessions --ignored
    $result=$LASTEXITCODE
    if (!$result) {
        & $TestBinary --exact two_s4u_accounts_reconnect_to_their_own_conpty_sessions --ignored --nocapture
        $result=$LASTEXITCODE
    }
    if (!$result) {
        & $TestBinary --exact s4u_session_local_and_history_require_the_target_job --ignored
        $result=$LASTEXITCODE
    }
    if (!$result) {
        & $TestBinary --exact supervisor_loss_with_two_sessions_and_suspended_transport --ignored --nocapture
        $result=$LASTEXITCODE
    }
    if (!$server.HasExited) {$server.Kill()}
    $server.WaitForExit()
    if($result){
        foreach($taskName in $tasks){
            $info=Get-ScheduledTaskInfo -TaskName $taskName
            Write-Output "$taskName last=$($info.LastRunTime) result=$($info.LastTaskResult)"
        }
        throw "Windows Session regression failed: $(Get-Content -LiteralPath $serverLog -Raw)"
    }
} finally {
    if($server -and !$server.HasExited){$server.Kill();$server.WaitForExit()}
    foreach($collector in $collectors){if(!$collector.WaitForExit(3000)){$collector.Kill();$collector.WaitForExit()}}
    foreach($taskName in $tasks){Stop-ScheduledTask -TaskName $taskName; Unregister-ScheduledTask -TaskName $taskName -Confirm:$false}
    foreach($sid in $granted){[StptProbeBatchLogon]::Set($sid,$false)}
    foreach($user in $users){Remove-LocalUser -SID $user.SID}
    if($transportSecret){$transportSecret.Dispose()}
    if((Resolve-Path -LiteralPath $root).Path -eq $root){Remove-Item -Recurse -Force -LiteralPath $root}
}
