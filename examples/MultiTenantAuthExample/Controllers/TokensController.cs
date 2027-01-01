using HeroSdJwt.Encoding;
using HeroSdJwt.Issuance;
using HeroSdJwt.Primitives;
using HeroSdJwt.Verification;
using Microsoft.AspNetCore.Mvc;
using MultiTenantAuthExample.Models;
using MultiTenantAuthExample.Services;
using System.Text.Json;

namespace MultiTenantAuthExample.Controllers;

/// <summary>
/// Multi-tenant SD-JWT token operations (DEMO ONLY — DO NOT USE IN PRODUCTION).
/// </summary>
[ApiController]
[Route("api/[controller]")]
[Produces("application/json")]
public class TokensController(
    ITenantService tenantService,
    ISdJwtIssuer issuer,
    ISdJwtVerifier verifier,
    IHostEnvironment environment,
    ILogger<TokensController> logger) : ControllerBase
{
    private readonly ITenantService _tenantService = tenantService;
    private readonly ISdJwtIssuer _issuer = issuer;
    private readonly ISdJwtVerifier _verifier = verifier;
    private readonly IHostEnvironment _environment = environment;
    private readonly ILogger<TokensController> _logger = logger;

    /// <summary>
    /// Issues a new SD-JWT for a specific tenant.
    /// </summary>
    /// <param name="request">Token issuance request with tenant context.</param>
    /// <returns>SD-JWT in combined format with metadata.</returns>
    /// <response code="200">Token issued successfully</response>
    /// <response code="400">Invalid request or tenant not found</response>
    [HttpPost("issue")]
    [ProducesResponseType(typeof(TokenIssueResponse), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status400BadRequest)]
    public IActionResult IssueToken([FromBody] TokenIssueRequest request)
    {
        if (!_environment.IsDevelopment())
        {
            return Problem("Demo token issuance is disabled outside the Development environment.", statusCode: StatusCodes.Status403Forbidden);
        }

        // Validate tenant
        if (!_tenantService.IsTenantValid(request.TenantId))
        {
            _logger.LogWarning("Token issuance failed: Invalid tenant {TenantId}", request.TenantId);
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid Tenant",
                Detail = $"Tenant '{request.TenantId}' not found or inactive",
                Status = StatusCodes.Status400BadRequest
            });
        }

        var tenant = _tenantService.GetTenant(request.TenantId)!;
        var maxLifetime = tenant.MaxTokenLifetimeSeconds ?? 3600;
        var lifetimeSeconds = request.TokenLifetimeSeconds ?? maxLifetime;
        if (lifetimeSeconds <= 0 || lifetimeSeconds > maxLifetime)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid Token Lifetime",
                Detail = $"TokenLifetimeSeconds must be between 1 and {maxLifetime}.",
                Status = StatusCodes.Status400BadRequest
            });
        }

        var signingKey = _tenantService.GetCurrentSigningKey(request.TenantId);

        if (signingKey == null)
        {
            _logger.LogError("No signing key available for tenant {TenantId}", request.TenantId);
            return Problem("Signing key not available for tenant", statusCode: StatusCodes.Status500InternalServerError);
        }

        try
        {
            // Start from caller-supplied claims, then enforce tenant defaults and authoritative claims
            var claims = new Dictionary<string, object>(request.Claims);

            if (tenant.DefaultClaims != null)
            {
                foreach (var (key, value) in tenant.DefaultClaims)
                {
                    claims[key] = value;
                }
            }

            var now = DateTimeOffset.UtcNow;
            var expiresAt = now.AddSeconds(lifetimeSeconds).ToUnixTimeSeconds();
            claims["sub"] = request.Subject;
            claims["iss"] = $"https://example.com/tenants/{request.TenantId}";
            claims["aud"] = $"https://api.example.com/tenants/{request.TenantId}";
            claims["tenant_id"] = request.TenantId;
            claims["iat"] = now.ToUnixTimeSeconds();
            claims["exp"] = expiresAt;

            // Issue SD-JWT with tenant's current key
            var sdJwt = _issuer.CreateSdJwt(
                claims,
                request.SelectivelyDisclosableClaims ?? [],
                signingKey,
                HashAlgorithm.Sha256,
                SignatureAlgorithm.HS256,
                keyId: tenant.CurrentKeyId  // Include kid for key rotation support
            );

            _logger.LogInformation(
                "Issued SD-JWT for tenant {TenantId}, subject {Subject}, key {KeyId}, {DisclosureCount} disclosures",
                request.TenantId, request.Subject, tenant.CurrentKeyId, sdJwt.Disclosures.Count);

            return Ok(new TokenIssueResponse
            {
                SdJwt = sdJwt.ToCombinedFormat(),
                TenantId = request.TenantId,
                KeyId = tenant.CurrentKeyId,
                ExpiresAt = expiresAt,
                SelectivelyDisclosableClaims = request.SelectivelyDisclosableClaims ?? []
            });
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to issue token for tenant {TenantId}", request.TenantId);
            return Problem("Token issuance failed", statusCode: StatusCodes.Status500InternalServerError);
        }
    }

    /// <summary>
    /// Verifies an SD-JWT presentation with tenant-aware key resolution.
    /// </summary>
    /// <param name="request">Verification request with presentation and optional tenant hint.</param>
    /// <returns>Verification result with disclosed claims.</returns>
    /// <response code="200">Verification completed (check IsValid field)</response>
    /// <response code="400">Invalid request format</response>
    [HttpPost("verify")]
    [ProducesResponseType(typeof(TokenVerifyResponse), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status400BadRequest)]
    public IActionResult VerifyToken([FromBody] TokenVerifyRequest request)
    {
        if (string.IsNullOrWhiteSpace(request.Presentation))
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid Request",
                Detail = "Presentation is required",
                Status = StatusCodes.Status400BadRequest
            });
        }

        if (System.Text.Encoding.UTF8.GetByteCount(request.Presentation) > Constants.MAX_JWT_SIZE_BYTES)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Presentation Too Large",
                Detail = $"Presentation exceeds maximum allowed size of {Constants.MAX_JWT_SIZE_BYTES} bytes",
                Status = StatusCodes.Status400BadRequest
            });
        }

        try
        {
            // Extract tenant hint from JWT payload if not provided (strictly before verification only for key routing)
            string? tenantId = request.TenantId;
            string? keyId = null;

            var firstSeparator = request.Presentation.IndexOf('~');
            var jwt = firstSeparator >= 0 ? request.Presentation[..firstSeparator] : request.Presentation;
            var jwtParts = jwt.Split('.');

            if (string.IsNullOrEmpty(tenantId) && jwtParts.Length == 3)
            {
                try
                {
                    var payloadBytes = Base64UrlEncoder.DecodeBytes(jwtParts[1]);
                    using var doc = JsonDocument.Parse(payloadBytes);
                    if (doc.RootElement.TryGetProperty("tenant_id", out var tenantIdElement) &&
                        tenantIdElement.ValueKind == JsonValueKind.String)
                    {
                        tenantId = tenantIdElement.GetString();
                    }

                    var headerBytes = Base64UrlEncoder.DecodeBytes(jwtParts[0]);
                    using var headerDoc = JsonDocument.Parse(headerBytes);
                    if (headerDoc.RootElement.TryGetProperty("kid", out var kidElement) &&
                        kidElement.ValueKind == JsonValueKind.String)
                    {
                        keyId = kidElement.GetString();
                    }
                }
                catch (Exception ex)
                {
                    _logger.LogWarning(ex, "Failed to extract tenant_id from JWT payload");
                }
            }

            if (string.IsNullOrEmpty(tenantId))
            {
                _logger.LogWarning("Could not determine tenant for verification");
                return Ok(new TokenVerifyResponse
                {
                    IsValid = false,
                    Errors = ["Could not determine tenant from presentation"]
                });
            }

            if (!_tenantService.IsTenantValid(tenantId))
            {
                _logger.LogWarning("Verification failed: Invalid tenant {TenantId}", tenantId);
                return Ok(new TokenVerifyResponse
                {
                    IsValid = false,
                    TenantId = tenantId,
                    Errors = [$"Tenant '{tenantId}' not found or inactive"]
                });
            }

            // Create tenant-specific key resolver
            var keyResolver = _tenantService.CreateKeyResolver(tenantId);

            // Verify with key rotation support (explicitly opt into HS256 symmetric policy + tenant issuer/audience)
            var tenantVerifier = ((ISdJwtVerifierFactory)_verifier).CreateVerifier(new SdJwtVerificationOptions
            {
                ExpectedKeyType = VerificationKeyType.Symmetric,
                ExpectedIssuer = $"https://example.com/tenants/{tenantId}",
                ExpectedAudience = $"https://api.example.com/tenants/{tenantId}"
            });
            var result = tenantVerifier.TryVerifyPresentation(
                request.Presentation,
                keyResolver: keyResolver,
                fallbackKey: _tenantService.GetCurrentSigningKey(tenantId) // For tokens without kid
            );

            if (result.IsValid)
            {
                // Verify the authenticated JWT payload's tenant_id matches the resolved tenant
                string? verifiedTenantId = null;
                if (jwtParts.Length == 3)
                {
                    var verifiedPayloadBytes = Base64UrlEncoder.DecodeBytes(jwtParts[1]);
                    using var verifiedDoc = JsonDocument.Parse(verifiedPayloadBytes);
                    if (verifiedDoc.RootElement.TryGetProperty("tenant_id", out var verifiedTenantElement) &&
                        verifiedTenantElement.ValueKind == JsonValueKind.String)
                    {
                        verifiedTenantId = verifiedTenantElement.GetString();
                    }
                }

                if (!string.Equals(verifiedTenantId, tenantId, StringComparison.Ordinal))
                {
                    _logger.LogWarning("Verified token tenant_id '{VerifiedTenant}' did not match expected tenant '{ExpectedTenant}'", verifiedTenantId, tenantId);
                    return Ok(new TokenVerifyResponse
                    {
                        IsValid = false,
                        TenantId = tenantId,
                        Errors = ["Token tenant_id claim does not match the expected tenant"]
                    });
                }

                _logger.LogInformation(
                    "Successfully verified SD-JWT for tenant {TenantId}, key {KeyId}, {ClaimCount} claims disclosed",
                    tenantId, keyId ?? "unknown", result.DisclosedClaims.Count);
            }
            else
            {
                _logger.LogWarning(
                    "Verification failed for tenant {TenantId}: {Errors}",
                    tenantId, string.Join(", ", result.Errors));
            }

            return Ok(new TokenVerifyResponse
            {
                IsValid = result.IsValid,
                TenantId = tenantId,
                KeyId = keyId,
                DisclosedClaims = result.IsValid ? result.DisclosedClaims : null,
                Errors = result.IsValid ? null : [.. result.Errors.Select(e => e.ToString())]
            });
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Verification error");
            return Ok(new TokenVerifyResponse
            {
                IsValid = false,
                Errors = ["Internal verification error"]
            });
        }
    }

    /// <summary>
    /// Lists all configured tenants.
    /// </summary>
    /// <returns>List of tenant information.</returns>
    [HttpGet("tenants")]
    [ProducesResponseType(typeof(IEnumerable<object>), StatusCodes.Status200OK)]
    public IActionResult GetTenants()
    {
        if (!_environment.IsDevelopment())
        {
            return Problem("Demo tenant listing is disabled outside the Development environment.", statusCode: StatusCodes.Status403Forbidden);
        }

        var tenants = _tenantService.GetAllTenants().Select(t => new
        {
            t.TenantId,
            t.TenantName,
            t.CurrentKeyId,
            AvailableKeys = t.SigningKeys.Keys.ToArray(),
            t.IsActive
        });

        return Ok(tenants);
    }
}
