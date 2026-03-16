namespace PolicyPilot.Api.Services;

public interface IAuthService
{
    Task<(bool Success, string? Token, string? Role, string? Email)> AuthenticateAsync(string email, string password);
}
