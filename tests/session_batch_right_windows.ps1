if (-not ('StptProbeBatchLogon' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Principal;

public static class StptProbeBatchLogon {
    [StructLayout(LayoutKind.Sequential)]
    struct Attributes {
        public uint Length;
        public IntPtr RootDirectory, ObjectName;
        public uint Flags;
        public IntPtr SecurityDescriptor, SecurityQualityOfService;
    }
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct Right {
        public ushort Length, MaximumLength;
        [MarshalAs(UnmanagedType.LPWStr)] public string Buffer;
    }
    [DllImport("advapi32.dll")]
    static extern uint LsaOpenPolicy(IntPtr system, ref Attributes attributes, uint access, out IntPtr policy);
    [DllImport("advapi32.dll")]
    static extern uint LsaAddAccountRights(IntPtr policy, byte[] sid, ref Right right, uint count);
    [DllImport("advapi32.dll")]
    static extern uint LsaRemoveAccountRights(IntPtr policy, byte[] sid, byte allRights, ref Right right, uint count);
    [DllImport("advapi32.dll")]
    static extern uint LsaNtStatusToWinError(uint status);
    [DllImport("advapi32.dll")]
    static extern uint LsaClose(IntPtr policy);

    static void Check(uint status) {
        if (status != 0) throw new Win32Exception((int)LsaNtStatusToWinError(status));
    }
    public static void Set(SecurityIdentifier sid, bool grant) {
        SetRight(sid, grant, "SeBatchLogonRight");
    }
    public static void SetService(SecurityIdentifier sid, bool grant) {
        SetRight(sid, grant, "SeServiceLogonRight");
    }
    static void SetRight(SecurityIdentifier sid, bool grant, string name) {
        var right = new Right { Buffer = name, Length = (ushort)(2 * name.Length),
                                MaximumLength = (ushort)(2 * (name.Length + 1)) };
        var bytes = new byte[sid.BinaryLength];
        sid.GetBinaryForm(bytes, 0);
        var attrs = new Attributes { Length = (uint)Marshal.SizeOf(typeof(Attributes)) };
        IntPtr policy;
        // POLICY_LOOKUP_NAMES; adding the first right also needs POLICY_CREATE_ACCOUNT.
        Check(LsaOpenPolicy(IntPtr.Zero, ref attrs, grant ? 0x810u : 0x800u, out policy));
        try {
            if (grant) Check(LsaAddAccountRights(policy, bytes, ref right, 1));
            else {
                uint status = LsaRemoveAccountRights(policy, bytes, 0, ref right, 1);
                if (status != 0xc0000034u) Check(status); // The SID may already be absent.
            }
        } finally { LsaClose(policy); }
    }
}
'@ -ErrorAction Stop
}
