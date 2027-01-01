// =====================================================================
// DEMO ONLY — DO NOT USE IN PRODUCTION
// This sample uses a hardcoded symmetric demo key and an unauthenticated
// demo credential check in Development only. Replace with a secure secret
// store (e.g., Key Vault / HSM) and real identity provider before deploying.
// =====================================================================

using HeroSdJwt.Issuance;
using HeroSdJwt.Presentation;
using HeroSdJwt.Primitives;
using HeroSdJwt.Verification;
using Microsoft.AspNetCore.Authentication;
using Scalar.AspNetCore;
#if NET9_0_OR_GREATER
using Microsoft.AspNetCore.OpenApi;
#endif

var builder = WebApplication.CreateBuilder(args);

// Add services to the container
#if NET9_0_OR_GREATER
builder.Services.AddOpenApi();
#else
// .NET 8: Use Swashbuckle for OpenAPI generation (AddOpenApi requires .NET 9+)
builder.Services.AddEndpointsApiExplorer();
builder.Services.AddSwaggerGen();
#endif

// Register SD-JWT services (verifier, issuer, presenter, etc.)
builder.Services.AddSdJwtServices();

// Configure SD-JWT authentication
const string DemoSigningKeyBase64 = "VGhpc0lzQVNlY3JldEtleUZvclNESldURGVtb05lZWRzVG9CZTMyQnl0ZXM=";

var issuerConfig = builder.Configuration["SdJwt:Issuer"];
var audienceConfig = builder.Configuration["SdJwt:Audience"];
if (string.IsNullOrWhiteSpace(issuerConfig))
{
    throw new InvalidOperationException("Configuration value 'SdJwt:Issuer' is required and cannot be blank.");
}
if (string.IsNullOrWhiteSpace(audienceConfig))
{
    throw new InvalidOperationException("Configuration value 'SdJwt:Audience' is required and cannot be blank.");
}

var signingKeyBase64 = builder.Configuration["SdJwt:SigningKey"];
if (string.IsNullOrWhiteSpace(signingKeyBase64))
{
    throw new InvalidOperationException("Configuration value 'SdJwt:SigningKey' is required and cannot be blank.");
}
if (!builder.Environment.IsDevelopment() &&
    string.Equals(signingKeyBase64, DemoSigningKeyBase64, StringComparison.Ordinal))
{
    throw new InvalidOperationException("The sample demo signing key cannot be used outside the Development environment.");
}
var signingKey = Convert.FromBase64String(signingKeyBase64);
if (signingKey.Length < 32)
{
    throw new InvalidOperationException("Configuration value 'SdJwt:SigningKey' must decode to at least 32 bytes for HS256.");
}

builder.Services.AddAuthentication()
    .AddSdJwt(options =>
    {
        // Configure the signing key for verification
        options.FallbackKey = signingKey;

        // Configure verification options
        options.VerificationOptions = new SdJwtVerificationOptions
        {
            ExpectedKeyType = VerificationKeyType.Symmetric,
            ClockSkew = TimeSpan.FromMinutes(5),
            RequireKeyBinding = false,
            ExpectedIssuer = issuerConfig,
            ExpectedAudience = audienceConfig
        };
    });

builder.Services.AddAuthorization();

var app = builder.Build();

// Configure the HTTP request pipeline
if (app.Environment.IsDevelopment())
{
#if NET9_0_OR_GREATER
    app.MapOpenApi();
#endif
    app.MapScalarApiReference(options =>
    {
        options
            .WithTitle("HeroSD-JWT Example API")
            .WithTheme(ScalarTheme.Purple)
            .WithDefaultHttpClient(ScalarTarget.CSharp, ScalarClient.HttpClient);
    });
}

app.UseHttpsRedirection();

// Enable authentication and authorization middleware
app.UseAuthentication();
app.UseAuthorization();

// =====================================================================
// Public Endpoints (No Authentication Required)
// =====================================================================

app.MapGet("/", () => new
{
    message = "HeroSD-JWT Example API",
    version = "1.0.0",
    endpoints = new
    {
        token = "/token - Issue a new SD-JWT",
        profile = "/api/profile - Get user profile (requires authentication)",
        claims = "/api/claims - Get all disclosed claims (requires authentication)"
    }
})
.WithName("GetRoot");

// =====================================================================
// Token Issuance Endpoint (Development / Demo Only)
// =====================================================================

if (app.Environment.IsDevelopment())
{
    app.MapPost("/token", (ISdJwtIssuer issuer, ISdJwtPresenter presenter, IConfiguration config, UserCredentials credentials) =>
    {
        // In a real application, you would validate credentials against a database
        if (credentials.Username != "demo" || credentials.Password != "password")
        {
            return Results.Unauthorized();
        }

        // Create claims for the user
        var claims = new Dictionary<string, object>
        {
            ["sub"] = "user-12345",
            ["name"] = "John Doe",
            ["email"] = "john.doe@example.com",
            ["role"] = "admin",
            ["department"] = "Engineering",
            ["phone"] = "+1-555-0123",
            ["address"] = new Dictionary<string, object>
            {
                ["street"] = "123 Main St",
                ["city"] = "San Francisco",
                ["state"] = "CA",
                ["zip"] = "94105"
            },
            ["iss"] = issuerConfig,
            ["aud"] = audienceConfig,
            ["iat"] = DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
            ["exp"] = DateTimeOffset.UtcNow.AddHours(1).ToUnixTimeSeconds()
        };

        // Mark which claims should be selectively disclosable
        var selectiveClaims = new[]
        {
            "email",       // User can choose whether to disclose email
            "phone",       // User can choose whether to disclose phone
            "department",  // User can choose whether to disclose department
            "address"      // Entire address object can be selectively disclosed
        };

        // Create the SD-JWT
        var sdJwt = issuer.CreateSdJwt(
            claims,
            selectiveClaims,
            signingKey,
            HashAlgorithm.Sha256,
            SignatureAlgorithm.HS256,
            holderPublicKey: null,
            decoyDigestCount: 2  // Add 2 decoy digests for privacy
        );

        // Create a full presentation (holder can later choose to disclose only some claims)
        var presentation = presenter.FormatPresentation(
            presenter.CreatePresentationWithAllClaims(sdJwt));

        return Results.Ok(new
        {
            token = presentation,
            type = "SD-JWT",
            expiresIn = 3600,
            message = "Token issued successfully. Use this token in the Authorization header as 'Bearer {token}'",
            selectiveDisclosure = new
            {
                enabled = true,
                disclosableClaims = selectiveClaims,
                note = "In a real application, the holder would create selective presentations"
            }
        });
    })
    .WithName("IssueToken")
    .Accepts<UserCredentials>("application/json");
}

// =====================================================================
// Protected Endpoints (Authentication Required)
// =====================================================================

app.MapGet("/api/profile", (HttpContext context) =>
{
    // Extract claims from the authenticated user
    var name = context.User.FindFirst("name")?.Value;
    var email = context.User.FindFirst("email")?.Value;
    var role = context.User.FindFirst("role")?.Value;
    var department = context.User.FindFirst("department")?.Value;

    return Results.Ok(new
    {
        name,
        email,
        role,
        department,
        message = "Profile retrieved successfully from disclosed SD-JWT claims"
    });
})
.WithName("GetProfile")
.RequireAuthorization();

app.MapGet("/api/claims", (HttpContext context) =>
{
    // Get all claims from the authenticated user
    var allClaims = context.User.Claims
        .Select(c => new { c.Type, c.Value })
        .ToList();

    return Results.Ok(new
    {
        userId = context.User.FindFirst("sub")?.Value,
        claims = allClaims,
        message = "All disclosed claims from the SD-JWT presentation"
    });
})
.WithName("GetClaims")
.RequireAuthorization();

app.MapGet("/api/admin", (HttpContext context) =>
{
    var role = context.User.FindFirst("role")?.Value;

    return role != "admin"
        ? Results.Forbid()
        : Results.Ok(new
        {
            message = "Welcome admin! You have access to this protected resource.",
            role,
            timestamp = DateTimeOffset.UtcNow
        });
})
.WithName("AdminOnly")
.RequireAuthorization();

app.Run();

// =====================================================================
// Request Models
// =====================================================================

internal record UserCredentials(string Username, string Password);
