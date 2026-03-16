using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using PolicyPilot.Api.Models;

namespace PolicyPilot.Api.Services;

public class AuthService : IAuthService
{
    private readonly JwtSettings _jwtSettings;
    private readonly ILogger<AuthService> _logger;

    public AuthService(IOptions<JwtSettings> jwtSettings, ILogger<AuthService> logger)
    {
        _jwtSettings = jwtSettings.Value;
        _logger = logger;
    }

    public Task<(bool Success, string? Token, string? Role, string? Email)> AuthenticateAsync(string email, string password)
    {
        // Validate credentials against hardcoded rules
        string? role = null;
        
        // HR authentication
        if (email == "hr@bmad.com" && password == "PasswordBmad")
        {
            role = "HR";
        }
        // Staff authentication - any email starting with 'staff' at @bmad.com domain
        else if (email.StartsWith("staff", StringComparison.OrdinalIgnoreCase) 
                 && email.EndsWith("@bmad.com", StringComparison.OrdinalIgnoreCase) 
                 && password == "Staff1Bmad")
        {
            role = "Staff";
        }

        // If credentials are invalid, return generic error (no password logging)
        if (string.IsNullOrEmpty(role))
        {
            _logger.LogWarning("Authentication failed for email: {Email}", email);
            return Task.FromResult<(bool, string?, string?, string?)>((false, null, null, null));
        }

        // Generate JWT token
        var token = GenerateToken(email, role);
        
        _logger.LogInformation("Authentication successful for email: {Email}, role: {Role}", email, role);
        
        return Task.FromResult<(bool, string?, string?, string?)>((true, token, role, email));
    }

    private string GenerateToken(string email, string role)
    {
        var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(_jwtSettings.Secret));
        var credentials = new SigningCredentials(key, SecurityAlgorithms.HmacSha256);

        var claims = new[]
        {
            new Claim(JwtRegisteredClaimNames.Sub, email),
            new Claim("role", role),
            new Claim(JwtRegisteredClaimNames.Email, email)
        };

        var token = new JwtSecurityToken(
            issuer: _jwtSettings.Issuer,
            audience: _jwtSettings.Audience,
            claims: claims,
            expires: DateTime.UtcNow.AddHours(8),
            signingCredentials: credentials
        );

        var tokenHandler = new JwtSecurityTokenHandler();
        return tokenHandler.WriteToken(token);
    }
}
