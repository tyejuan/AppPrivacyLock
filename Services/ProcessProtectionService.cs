using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Principal;

namespace AppPrivacyLock.Services;

/// <summary>
/// 进程自我保护：通过收紧当前进程的内核对象 DACL（拒绝外部 PROCESS_TERMINATE / PROCESS_SUSPEND_RESUME），
/// 防止普通权限下的任务管理器或 taskkill 直接结束进程。
/// </summary>
public static class ProcessProtectionService
{
    private const uint DACL_SECURITY_INFORMATION = 0x00000004;
    private const uint PROTECTED_DACL_SECURITY_INFORMATION = 0x80000000;
    private const int SE_KERNEL_OBJECT = 6;
    private const uint SDDL_REVISION_1 = 1;

    private static IntPtr _originalDaclCopy = IntPtr.Zero;
    private static bool _isHardened;

    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentProcess();

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern uint GetSecurityInfo(
        IntPtr handle,
        int objectType,
        uint securityInfo,
        IntPtr ppsidOwner,
        IntPtr ppsidGroup,
        out IntPtr ppDacl,
        IntPtr ppSacl,
        out IntPtr ppSecurityDescriptor);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern uint SetSecurityInfo(
        IntPtr handle,
        int objectType,
        uint securityInfo,
        IntPtr psidOwner,
        IntPtr psidGroup,
        IntPtr pDacl,
        IntPtr pSacl);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ConvertStringSecurityDescriptorToSecurityDescriptor(
        string stringSecurityDescriptor,
        uint stringSDRevision,
        out IntPtr securityDescriptor,
        out uint securityDescriptorSize);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetSecurityDescriptorDacl(
        IntPtr pSecurityDescriptor,
        [MarshalAs(UnmanagedType.Bool)] out bool bDaclPresent,
        out IntPtr pDacl,
        [MarshalAs(UnmanagedType.Bool)] out bool bDaclDefaulted);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr LocalFree(IntPtr hMem);

    public static bool IsElevated()
    {
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            var principal = new WindowsPrincipal(identity);
            return principal.IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch
        {
            return false;
        }
    }

    public static bool EnableDaclProtection(out string message)
    {
        if (_isHardened)
        {
            message = "进程 DACL 防结束保护已生效";
            return true;
        }

        IntPtr hProcess = GetCurrentProcess();

        // Save original security descriptor so we can restore it cleanly if user turns off self-protection
        if (_originalDaclCopy == IntPtr.Zero)
        {
            uint getErr = GetSecurityInfo(
                hProcess,
                SE_KERNEL_OBJECT,
                DACL_SECURITY_INFORMATION,
                IntPtr.Zero,
                IntPtr.Zero,
                out _,
                IntPtr.Zero,
                out IntPtr origSd);

            if (getErr == 0)
            {
                _originalDaclCopy = origSd;
            }
        }

        // Deny PROCESS_TERMINATE (0x0001), PROCESS_VM_OPERATION (0x0008), PROCESS_VM_WRITE (0x0020),
        // PROCESS_SUSPEND_RESUME (0x0800) for Everyone (WD),
        // while allowing SYNCHRONIZE | READ_CONTROL | QUERY_INFORMATION | QUERY_LIMITED_INFORMATION (0x00121400)
        // so watchdog & Windows shell continue working cleanly, and keeping SYSTEM (SY) full access.
        const string sddl = "D:P(D;;0x0829;;;WD)(A;;0x00121400;;;WD)(A;;0x00040000;;;OW)(A;;GA;;;SY)";

        if (!ConvertStringSecurityDescriptorToSecurityDescriptor(sddl, SDDL_REVISION_1, out IntPtr newSd, out _))
        {
            message = $"创建安全描述符失败 ({new Win32Exception(Marshal.GetLastWin32Error()).Message})";
            return false;
        }

        try
        {
            if (!GetSecurityDescriptorDacl(newSd, out bool daclPresent, out IntPtr pDacl, out _) || !daclPresent)
            {
                message = "读取目标 DACL 失败";
                return false;
            }

            uint err = SetSecurityInfo(
                hProcess,
                SE_KERNEL_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                IntPtr.Zero,
                IntPtr.Zero,
                pDacl,
                IntPtr.Zero);

            if (err != 0)
            {
                message = $"应用进程防结束保护失败 ({new Win32Exception((int)err).Message})";
                return false;
            }

            _isHardened = true;
            message = "进程防结束 DACL 保护已激活";
            return true;
        }
        finally
        {
            LocalFree(newSd);
        }
    }

    public static void DisableDaclProtection()
    {
        if (!_isHardened || _originalDaclCopy == IntPtr.Zero)
            return;

        if (GetSecurityDescriptorDacl(_originalDaclCopy, out bool daclPresent, out IntPtr origDacl, out _) && daclPresent)
        {
            SetSecurityInfo(
                GetCurrentProcess(),
                SE_KERNEL_OBJECT,
                DACL_SECURITY_INFORMATION,
                IntPtr.Zero,
                IntPtr.Zero,
                origDacl,
                IntPtr.Zero);
        }

        _isHardened = false;
    }
}
