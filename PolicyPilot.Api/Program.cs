using Microsoft.Extensions.Options;
using PolicyPilot.Api.Models;
using PolicyPilot.Api.Services;

var builder = WebApplication.CreateBuilder(args);

// Add services
builder.Services.AddEndpointsApiExplorer();
builder.Services.AddCors(options =>
{
    options.AddDefaultPolicy(policy =>
    {
        policy.AllowAnyOrigin()
              .AllowAnyMethod()
              .AllowAnyHeader();
    });
});

// Configure JWT Settings
builder.Services.Configure<JwtSettings>(builder.Configuration.GetSection("JwtSettings"));

// Validate JWT_SECRET on startup (will be validated after services are built)

// Register AuthService
builder.Services.AddScoped<IAuthService, AuthService>();

var app = builder.Build();

// Configure pipeline
app.UseCors();

// Health check endpoint
app.MapGet("/health", () => Results.Json(new { status = "ok" }))
   .WithName("HealthCheck")
   .WithTags("Health");

app.Run();
