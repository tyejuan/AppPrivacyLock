using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;

namespace AppPrivacyLock.Services;

/// <summary>
/// 轻量封装 Windows 原生 DPAPI (CryptProtectData / CryptUnprotectData)，
/// 无需额外 NuGet 包，仅当前 Windows 用户账号可解密。
/// </summary>
internal static class DpapiCrypto
{
    private const uint CRYPTPROTECT_UI_FORBIDDEN = 0x1;
    private static readonly byte[] Entropy = Encoding.UTF8.GetBytes("AppPrivacyLock::DPAPI::v1::Entropy");

    [StructLayout(LayoutKind.Sequential)]
    private struct DATA_BLOB
    {
        public int cbData;
        public IntPtr pbData;
    }

    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptProtectData(
        ref DATA_BLOB pDataIn,
        string? szDataDescr,
        ref DATA_BLOB pOptionalEntropy,
        IntPtr pvReserved,
        IntPtr pPromptStruct,
        uint dwFlags,
        out DATA_BLOB pDataOut);

    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptUnprotectData(
        ref DATA_BLOB pDataIn,
        IntPtr ppszDataDescr,
        ref DATA_BLOB pOptionalEntropy,
        IntPtr pvReserved,
        IntPtr pPromptStruct,
        uint dwFlags,
        out DATA_BLOB pDataOut);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr LocalFree(IntPtr hMem);

    public static byte[] Protect(byte[] plainBytes)
    {
        var inputBlob = ToBlob(plainBytes);
        var entropyBlob = ToBlob(Entropy);
        DATA_BLOB outputBlob = default;

        try
        {
            bool ok = CryptProtectData(
                ref inputBlob,
                "AppPrivacyLockConfig",
                ref entropyBlob,
                IntPtr.Zero,
                IntPtr.Zero,
                CRYPTPROTECT_UI_FORBIDDEN,
                out outputBlob);

            if (!ok)
                throw new Win32Exception(Marshal.GetLastWin32Error());

            byte[] result = new byte[outputBlob.cbData];
            Marshal.Copy(outputBlob.pbData, result, 0, outputBlob.cbData);
            return result;
        }
        finally
        {
            FreeBlob(ref inputBlob);
            FreeBlob(ref entropyBlob);
            if (outputBlob.pbData != IntPtr.Zero)
                LocalFree(outputBlob.pbData);
        }
    }

    public static byte[] Unprotect(byte[] encryptedBytes)
    {
        var inputBlob = ToBlob(encryptedBytes);
        var entropyBlob = ToBlob(Entropy);
        DATA_BLOB outputBlob = default;

        try
        {
            bool ok = CryptUnprotectData(
                ref inputBlob,
                IntPtr.Zero,
                ref entropyBlob,
                IntPtr.Zero,
                IntPtr.Zero,
                CRYPTPROTECT_UI_FORBIDDEN,
                out outputBlob);

            if (!ok)
                throw new Win32Exception(Marshal.GetLastWin32Error());

            byte[] result = new byte[outputBlob.cbData];
            Marshal.Copy(outputBlob.pbData, result, 0, outputBlob.cbData);
            return result;
        }
        finally
        {
            FreeBlob(ref inputBlob);
            FreeBlob(ref entropyBlob);
            if (outputBlob.pbData != IntPtr.Zero)
            {
                ZeroUnmanaged(outputBlob.pbData, outputBlob.cbData);
                LocalFree(outputBlob.pbData);
            }
        }
    }

    private static DATA_BLOB ToBlob(byte[] data)
    {
        IntPtr ptr = Marshal.AllocHGlobal(data.Length);
        Marshal.Copy(data, 0, ptr, data.Length);
        return new DATA_BLOB { cbData = data.Length, pbData = ptr };
    }

    private static void FreeBlob(ref DATA_BLOB blob)
    {
        if (blob.pbData != IntPtr.Zero)
        {
            ZeroUnmanaged(blob.pbData, blob.cbData);
            Marshal.FreeHGlobal(blob.pbData);
            blob.pbData = IntPtr.Zero;
            blob.cbData = 0;
        }
    }

    private static void ZeroUnmanaged(IntPtr ptr, int length)
    {
        if (ptr == IntPtr.Zero || length <= 0)
            return;

        byte[] zeros = new byte[Math.Min(length, 4096)];
        int offset = 0;
        while (offset < length)
        {
            int chunk = Math.Min(zeros.Length, length - offset);
            Marshal.Copy(zeros, 0, ptr + offset, chunk);
            offset += chunk;
        }
    }
}
