namespace PolicyPilot.Api.Models;

public class JwtSettings
{
    public string Secret { get; set; } = string.Empty;
    public string Issuer { get; set; } = string.Empty;
    public string Audience { get; set; } = string.Empty;

    public bool IsValid()
    {
        return !string.IsNullOrWhiteSpace(Secret) 
            && Secret.Length >= 32 
            && !string.IsNullOrWhiteSpace(Issuer) 
            && !string.IsNullOrWhiteSpace(Audience);
    }
}
