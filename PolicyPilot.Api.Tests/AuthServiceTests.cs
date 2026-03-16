using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using PolicyPilot.Api.Models;
using PolicyPilot.Api.Services;
using System.IdentityModel.Tokens.Jwt;

namespace PolicyPilot.Api.Tests;

public class AuthServiceTests
{
    private readonly JwtSettings _jwtSettings;
    private readonly ILogger<AuthService> _logger;

    public AuthServiceTests()
    {
        _jwtSettings = new JwtSettings
        {
            Secret = "your-32-character-secret-key-minimum-required-for-testing",
            Issuer = "policypilot-api",
            Audience = "policypilot-web"
        };

        _logger = new LoggerFactory().CreateLogger<AuthService>();
    }

    [Fact]
    public async Task AuthenticateAsync_ValidHRCredentials_ReturnsSuccessWithHRRole()
    {
        // Arrange
        var options = Options.Create(_jwtSettings);
        var authService = new AuthService(options, _logger);

        // Act
        var result = await authService.AuthenticateAsync("hr@bmad.com", "PasswordBmad");

        // Assert
        Assert.True(result.Success);
        Assert.Equal("HR", result.Role);
        Assert.Equal("hr@bmad.com", result.Email);
        Assert.NotNull(result.Token);
        
        // Verify token structure
        var handler = new JwtSecurityTokenHandler();
        var token = handler.ReadJwtToken(result.Token);
        Assert.Equal("hr@bmad.com", token.Subject);
        Assert.Equal("HR", token.Claims.First(c => c.Type == "role").Value);
        Assert.Equal("policypilot-api", token.Issuer);
        Assert.Equal("policypilot-web", token.Audiences.First());
    }

    [Fact]
    public async Task AuthenticateAsync_ValidStaffCredentials_ReturnsSuccessWithStaffRole()
    {
        // Arrange
        var options = Options.Create(_jwtSettings);
        var authService = new AuthService(options, _logger);

        // Act
        var result = await authService.AuthenticateAsync("staff1@bmad.com", "Staff1Bmad");

        // Assert
        Assert.True(result.Success);
        Assert.Equal("Staff", result.Role);
        Assert.Equal("staff1@bmad.com", result.Email);
        Assert.NotNull(result.Token);
        
        // Verify token structure
        var handler = new JwtSecurityTokenHandler();
        var token = handler.ReadJwtToken(result.Token);
        Assert.Equal("staff1@bmad.com", token.Subject);
        Assert.Equal("Staff", token.Claims.First(c => c.Type == "role").Value);
    }

    [Fact]
    public async Task AuthenticateAsync_InvalidCredentials_ReturnsFailure()
    {
        // Arrange
        var options = Options.Create(_jwtSettings);
        var authService = new AuthService(options, _logger);

        // Act
        var result = await authService.AuthenticateAsync("invalid@bmad.com", "WrongPassword");

        // Assert
        Assert.False(result.Success);
        Assert.Null(result.Token);
        Assert.Null(result.Role);
        Assert.Null(result.Email);
    }

    [Fact]
    public async Task AuthenticateAsync_HRWrongPassword_ReturnsFailure()
    {
        // Arrange
        var options = Options.Create(_jwtSettings);
        var authService = new AuthService(options, _logger);

        // Act
        var result = await authService.AuthenticateAsync("hr@bmad.com", "WrongPassword");

        // Assert
        Assert.False(result.Success);
        Assert.Null(result.Token);
    }

    [Fact]
    public async Task AuthenticateAsync_StaffWrongPassword_ReturnsFailure()
    {
        // Arrange
        var options = Options.Create(_jwtSettings);
        var authService = new AuthService(options, _logger);

        // Act
        var result = await authService.AuthenticateAsync("staff1@bmad.com", "WrongPassword");

        // Assert
        Assert.False(result.Success);
        Assert.Null(result.Token);
    }

    [Fact]
    public async Task AuthenticateAsync_StaffEmailPattern_ValidatesCorrectly()
    {
        // Arrange
        var options = Options.Create(_jwtSettings);
        var authService = new AuthService(options, _logger);

        // Act - Test various staff email patterns
        var result1 = await authService.AuthenticateAsync("staff@bmad.com", "Staff1Bmad");
        var result2 = await authService.AuthenticateAsync("staff123@bmad.com", "Staff1Bmad");
        var result3 = await authService.AuthenticateAsync("staffmember@bmad.com", "Staff1Bmad");

        // Assert
        Assert.True(result1.Success);
        Assert.True(result2.Success);
        Assert.True(result3.Success);
        Assert.All(new[] { result1, result2, result3 }, r => Assert.Equal("Staff", r.Role));
    }

    [Fact]
    public async Task AuthenticateAsync_GeneratedToken_HasCorrectExpiry()
    {
        // Arrange
        var options = Options.Create(_jwtSettings);
        var authService = new AuthService(options, _logger);

        // Act
        var result = await authService.AuthenticateAsync("hr@bmad.com", "PasswordBmad");

        // Assert
        var handler = new JwtSecurityTokenHandler();
        var token = handler.ReadJwtToken(result.Token);
        var expectedExpiry = DateTime.UtcNow.AddHours(8);
        var actualExpiry = token.ValidTo;
        
        // Allow 1 minute tolerance for test execution time
        Assert.True(Math.Abs((expectedExpiry - actualExpiry).TotalMinutes) < 1);
    }

    [Fact]
    public async Task AuthenticateAsync_GeneratedToken_ContainsAllRequiredClaims()
    {
        // Arrange
        var options = Options.Create(_jwtSettings);
        var authService = new AuthService(options, _logger);

        // Act
        var result = await authService.AuthenticateAsync("hr@bmad.com", "PasswordBmad");

        // Assert
        var handler = new JwtSecurityTokenHandler();
        var token = handler.ReadJwtToken(result.Token);
        
        Assert.NotNull(token.Claims.FirstOrDefault(c => c.Type == JwtRegisteredClaimNames.Sub));
        Assert.NotNull(token.Claims.FirstOrDefault(c => c.Type == "role"));
        Assert.NotNull(token.Claims.FirstOrDefault(c => c.Type == JwtRegisteredClaimNames.Email));
        Assert.NotNull(token.Claims.FirstOrDefault(c => c.Type == JwtRegisteredClaimNames.Iss));
        Assert.NotNull(token.Claims.FirstOrDefault(c => c.Type == JwtRegisteredClaimNames.Aud));
        Assert.NotNull(token.Claims.FirstOrDefault(c => c.Type == JwtRegisteredClaimNames.Exp));
        Assert.NotNull(token.Claims.FirstOrDefault(c => c.Type == JwtRegisteredClaimNames.Iat));
    }
}
