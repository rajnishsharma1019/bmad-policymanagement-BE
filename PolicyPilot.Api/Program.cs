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

var app = builder.Build();

// Configure pipeline
app.UseCors();

// Health check endpoint
app.MapGet("/health", () => Results.Json(new { status = "ok" }))
   .WithName("HealthCheck")
   .WithTags("Health");

app.Run();
