$ErrorActionPreference = 'Stop'
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class ProcessAccess {
    [DllImport("kernel32", SetLastError=true)]
    static extern IntPtr OpenProcess(uint rights, bool inherit, int pid);
    [DllImport("kernel32")]
    static extern bool CloseHandle(IntPtr handle);
    public static int Check(uint rights, int pid) {
        IntPtr handle = OpenProcess(rights, false, pid);
        if (handle == IntPtr.Zero) return Marshal.GetLastWin32Error();
        if (!CloseHandle(handle)) throw new InvalidOperationException();
        return 0;
    }
}
"@
$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
foreach ($right in 0x1000, 0x0010, 0x0040, 0x0001) {
    if ([ProcessAccess]::Check($right,$PID) -ne 0) { throw "Self check failed for $right" }
    $code = [ProcessAccess]::Check($right,$target)
    Write-Output "sid=$sid pid=$target right=$right win32=$code"
}
Write-Output 'access-probe-finished'
