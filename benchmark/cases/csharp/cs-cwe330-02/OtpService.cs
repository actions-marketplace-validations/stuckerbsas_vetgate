namespace Auth;

public class OtpService
{
    private readonly ISmsSender _sms;
    public OtpService(ISmsSender sms) { _sms = sms; }

    public async Task<string> SendOtp(string phone)
    {
        var code = Random.Shared.Next(100000, 999999).ToString();
        await _sms.Send(phone, $"Your code is {code}");
        return code;
    }
}
