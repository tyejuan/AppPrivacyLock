using System.IO;
using System.IO.Pipes;
using System.Text;

namespace AppPrivacyLock.Services;

/// <summary>
/// 桌面客户端（Session 1）与 SYSTEM 守护服务（Session 0）之间的命名管道客户端。
/// 服务端会校验调用方进程路径必须与 AppPrivacyLock.exe 完全一致，防止第三方脚本伪造指令。
/// </summary>
public static class GuardianIpc
{
    public const string PipeName = "AppPrivacyLock_Guardian_IPC_v1";

    public static bool IsServiceAlive()
    {
        string? reply = SendCommand("PING", timeoutMs: 250);
        return reply != null && reply.StartsWith("PONG", StringComparison.Ordinal);
    }

    public static bool NotifyResumeGuard()
    {
        string? reply = SendCommand("RESUME_GUARD", timeoutMs: 350);
        return reply == "OK";
    }

    public static bool NotifyPauseGuard()
    {
        string? reply = SendCommand("PAUSE_GUARD", timeoutMs: 350);
        return reply == "OK";
    }

    /// <summary>
    /// 通知 SYSTEM 服务：本次为经过密码/Hello 授权的合法退出或提权重启。
    /// graceSeconds = 0 表示保持不拉起，直到用户下次手动启动或重新登录桌面；
    /// graceSeconds > 0 表示宽限期内不拉起（用于提权重启切换）。
    /// </summary>
    public static bool NotifyAuthorizedExit(int graceSeconds = 0)
    {
        string? reply = SendCommand($"ALLOW_EXIT|{graceSeconds}", timeoutMs: 500);
        return reply == "OK";
    }

    public static bool SyncEncryptedBackup(byte[] encryptedConfigBytes)
    {
        if (encryptedConfigBytes == null || encryptedConfigBytes.Length == 0)
            return false;

        string b64 = Convert.ToBase64String(encryptedConfigBytes);
        string? reply = SendCommand($"SYNC_BACKUP|{b64}", timeoutMs: 600);
        return reply == "OK";
    }

    public static byte[]? TryFetchEncryptedBackup()
    {
        string? reply = SendCommand("GET_BACKUP", timeoutMs: 600);
        if (reply != null && reply.StartsWith("BACKUP|", StringComparison.Ordinal))
        {
            string b64 = reply["BACKUP|".Length..];
            if (!string.IsNullOrWhiteSpace(b64))
            {
                try
                {
                    return Convert.FromBase64String(b64);
                }
                catch
                {
                    return null;
                }
            }
        }
        return null;
    }

    /// <summary>
    /// 请求 SYSTEM 守护服务同步写入 Chrome / Edge / Firefox 官方 URLBlocklist 策略（及可选 hosts 兜底），
    /// 普通权限桌面客户端也可免 UAC 无感应用底层网站屏蔽。
    /// </summary>
    public static bool SyncWebBlockPolicies(string payloadJson)
    {
        if (string.IsNullOrWhiteSpace(payloadJson))
            return false;

        string b64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(payloadJson));
        string? reply = SendCommand($"SYNC_WEB_POLICY|{b64}", timeoutMs: 1200);
        return reply == "OK";
    }

    private static string? SendCommand(string command, int timeoutMs)
        => SendCommandAsync(command, timeoutMs).GetAwaiter().GetResult();

    private static async Task<string?> SendCommandAsync(string command, int timeoutMs)
    {
        try
        {
            using var deadline = new CancellationTokenSource(timeoutMs);
            using var client = new NamedPipeClientStream(".", PipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
            await client.ConnectAsync(deadline.Token).ConfigureAwait(false);

            using var reader = new StreamReader(client, Encoding.UTF8, detectEncodingFromByteOrderMarks: false, bufferSize: 4096, leaveOpen: true);

            await client.WriteAsync(Encoding.UTF8.GetBytes(command + "\n"), deadline.Token).ConfigureAwait(false);
            return await reader.ReadLineAsync(deadline.Token).ConfigureAwait(false);
        }
        catch
        {
            return null;
        }
    }
}
