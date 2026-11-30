# Run inside an elevated disposable Windows VM with stpt.exe and the windows_server test binary.
param([Parameter(Mandatory)][string]$Binary,[Parameter(Mandatory)][string]$TestBinary)
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'session_batch_right_windows.ps1')
$root=Join-Path $env:SystemDrive ('stpt-session-'+[Guid]::NewGuid().ToString('N'))
$users=@()
$tasks=@()
$granted=@()
$transport=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$scheduler=New-Object -ComObject 'Schedule.Service'
$scheduler.Connect()
$folder=$scheduler.GetFolder('\')
function Set-AclForFixture([string[]]$options) {
    & icacls.exe @options | Out-Null
    if($LASTEXITCODE){throw 'Failed to protect test files'}
}
try {
    $null=New-Item -ItemType Directory -Path $root
    Set-AclForFixture @($root,'/inheritance:r','/grant:r','*S-1-5-32-544:(OI)(CI)F','*S-1-5-18:(OI)(CI)F','*S-1-5-32-545:(X)')
    $bin=(New-Item -ItemType Directory "$root/bin").FullName
    Set-AclForFixture @($bin,'/grant','*S-1-5-32-545:(OI)(CI)RX')
    $exe=Join-Path $bin 'stpt.exe'
    Copy-Item -LiteralPath $Binary -Destination $exe
    $runtime=Join-Path (Split-Path -Parent $Binary) 'vcruntime140.dll'
    if(Test-Path -LiteralPath $runtime){Copy-Item -LiteralPath $runtime -Destination $bin}
    $keys=(New-Item -ItemType Directory "$root/keys").FullName
    $settings=@("identity_key='$root/server_key'","authorized_keys='$keys'","log_level='debug'","[windows_session_accounts]")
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
    [IO.File]::WriteAllLines($config,$settings)
    $env:STPT_TEST_FINGERPRINT=(& $exe server --config $config --fingerprint)
    if($LASTEXITCODE){throw 'fingerprint failed'}
    $start=[Diagnostics.ProcessStartInfo]::new($exe,"server --config $config --listen 127.0.0.1:0")
    $start.UseShellExecute=$false
    $start.CreateNoWindow=$true
    $start.RedirectStandardError=$true
    $server=[Diagnostics.Process]::Start($start)
    $startupLog=[Text.StringBuilder]::new()
    do {
        $read=$server.StandardError.ReadLineAsync()
        if(!$read.Wait(10000) -or $null -eq $read.Result){throw "Server readiness failed: $startupLog"}
        [void]$startupLog.AppendLine($read.Result)
        if($read.Result -match 'listening.*127\.0\.0\.1:(\d+)'){$env:STPT_TEST_PORT=$matches[1];break}
    }while($true)
    $log=$server.StandardError.ReadToEndAsync()
    & $TestBinary --exact two_windows_accounts_cannot_attach_to_each_others_retained_sessions --ignored
    $result=$LASTEXITCODE
    if (!$result) {
        & $TestBinary --exact two_s4u_accounts_reconnect_to_their_own_conpty_sessions --ignored
        $result=$LASTEXITCODE
    }
    $server.Kill()
    $server.WaitForExit()
    if($result){throw "Windows Session regression failed: $($log.Result)"}
} finally {
    if($server -and !$server.HasExited){$server.Kill();$server.WaitForExit()}
    foreach($taskName in $tasks){Stop-ScheduledTask -TaskName $taskName; Unregister-ScheduledTask -TaskName $taskName -Confirm:$false}
    foreach($sid in $granted){[StptProbeBatchLogon]::Set($sid,$false)}
    foreach($user in $users){Remove-LocalUser -SID $user.SID}
    if((Resolve-Path -LiteralPath $root).Path -eq $root){Remove-Item -Recurse -Force -LiteralPath $root}
}
