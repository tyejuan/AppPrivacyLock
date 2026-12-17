using Windows.Security.Credentials.UI;

namespace AppPrivacyLock.Services;

public record HelloVerifyResult(bool Success, string Message);

public class WindowsHelloService
{
    public async Task<(bool Available, string StatusText)> CheckAvailabilityAsync()
    {
        try
        {
            var availability = await UserConsentVerifier.CheckAvailabilityAsync();
            return availability switch
            {
                UserConsentVerifierAvailability.Available => (true, "Windows Hello 可用（指纹 / 人脸 / PIN）"),
                UserConsentVerifierAvailability.DeviceNotPresent => (false, "未检测到生物识别设备"),
                UserConsentVerifierAvailability.NotConfiguredForUser => (false, "当前账号尚未配置 Windows Hello"),
                UserConsentVerifierAvailability.DisabledByPolicy => (false, "Windows Hello 已被系统策略禁用"),
                UserConsentVerifierAvailability.DeviceBusy => (false, "Windows Hello 设备正忙"),
                _ => (false, $"Windows Hello 不可用 ({availability})")
            };
        }
        catch (Exception ex)
        {
            return (false, $"Windows Hello 检查失败: {ex.Message}");
        }
    }

    public async Task<HelloVerifyResult> VerifyAsync(IntPtr ownerHwnd, string message)
    {
        try
        {
            // Directly invoke RequestVerificationForWindowAsync without extra CheckAvailabilityAsync IPC roundtrip
            UserConsentVerificationResult result;
            if (ownerHwnd != IntPtr.Zero)
            {
                result = await UserConsentVerifierInterop.RequestVerificationForWindowAsync(ownerHwnd, message);
            }
            else
            {
                result = await UserConsentVerifier.RequestVerificationAsync(message);
            }

            return result switch
            {
                UserConsentVerificationResult.Verified => new HelloVerifyResult(true, "验证通过"),
                UserConsentVerificationResult.Canceled => new HelloVerifyResult(false, "已取消 Windows Hello 验证"),
                UserConsentVerificationResult.RetriesExhausted => new HelloVerifyResult(false, "重试次数过多，请改用独立密码"),
                UserConsentVerificationResult.DeviceNotPresent => new HelloVerifyResult(false, "未检测到验证设备"),
                UserConsentVerificationResult.NotConfiguredForUser => new HelloVerifyResult(false, "尚未配置 Windows Hello"),
                UserConsentVerificationResult.DisabledByPolicy => new HelloVerifyResult(false, "系统策略禁止使用 Windows Hello"),
                UserConsentVerificationResult.DeviceBusy => new HelloVerifyResult(false, "验证设备正忙，请稍后重试"),
                _ => new HelloVerifyResult(false, $"验证未通过 ({result})")
            };
        }
        catch (Exception ex)
        {
            return new HelloVerifyResult(false, $"调用 Windows Hello 失败: {ex.Message}");
        }
    }
}
