using HeroSdJwt.AspNetCore.Verification.Jwks;
using HeroSdJwt.Cryptography;
using HeroSdJwt.Encoding;
using HeroSdJwt.Internal;
using HeroSdJwt.Models;
using HeroSdJwt.Primitives;
using HeroSdJwt.VerifiableCredentials;
using HeroSdJwt.Verification;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using System.Globalization;
using System.Security.Claims;
using System.Text.Encodings.Web;
using System.Text.Json;

namespace HeroSdJwt.AspNetCore.Authentication;

/// <summary>
/// Authentication handler for SD-JWT (Selective Disclosure JSON Web Token) authentication.
/// Handles extraction, verification, and claims mapping for SD-JWT presentations.
/// </summary>
public class SdJwtAuthenticationHandler : AuthenticationHandler<SdJwtAuthenticationOptions>
{
    private readonly ISdJwtVerifier _verifier;

    /// <summary>
    /// Initializes a new instance of the <see cref="SdJwtAuthenticationHandler"/> class.
    /// </summary>
    /// <param name="options">The authentication options.</param>
    /// <param name="logger">The logger factory.</param>
    /// <param name="encoder">The URL encoder.</param>
    /// <param name="verifier">The SD-JWT verifier service.</param>
#pragma warning disable CS9113 // Parameter is unread - required for ASP.NET Core compatibility
    public SdJwtAuthenticationHandler(
        IOptionsMonitor<SdJwtAuthenticationOptions> options,
        ILoggerFactory logger,
        UrlEncoder encoder,
        ISdJwtVerifier verifier)
        : base(options, logger, encoder)
#pragma warning restore CS9113
    {
        _verifier = verifier ?? throw new ArgumentNullException(nameof(verifier));
    }

    /// <summary>
    /// Handles the authentication request.
    /// Extracts the SD-JWT from the Authorization header, verifies it, and creates a ClaimsPrincipal.
    /// </summary>
    /// <returns>An <see cref="AuthenticateResult"/> indicating success or failure.</returns>
    protected override async Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        // An HTTP Authorization field must identify exactly one credential.
        // Joining repeated fields can hand an ambiguous token to an application
        // verifier factory (which might call KMS or other remote services).
        if (Request.Headers.Authorization.Count > 1)
        {
            return AuthenticateResult.Fail("Multiple Authorization values are not supported");
        }

        // Extract token from Authorization header without allocating oversized strings
        if (!TryExtractTokenFromHeader(out var token, out var exceedsMaxSize))
        {
            if (exceedsMaxSize)
            {
                return AuthenticateResult.Fail("SD-JWT presentation exceeds maximum allowed size");
            }

            Logger.LogDebug("No SD-JWT token found in Authorization header");
            return AuthenticateResult.NoResult();
        }

        // A proxy may coalesce duplicate Authorization fields with a comma.
        // Comma is not part of the SD-JWT compact serialization alphabet.
        if (token!.Contains(','))
        {
            return AuthenticateResult.Fail("Invalid SD-JWT Authorization field");
        }

        // Do not create a potentially remote-backed verifier for a credential
        // which cannot possibly be a compact JWS. Only examine the issuer JWT
        // before the first SD-JWT separator; a valid presentation may end in '~'.
        // Span slicing avoids allocating strings for hostile Authorization input.
        var jwtEnd = token.IndexOf('~');
        var jwt = token.AsSpan(0, jwtEnd >= 0 ? jwtEnd : token.Length);
        if (!HasPlausibleCompactJwt(jwt) ||
            token.AsSpan().IndexOfAny(" \t\r\n") >= 0)
        {
            return AuthenticateResult.Fail("Invalid SD-JWT compact serialization");
        }

        // An SD-JWT presentation needs the first '~' even without
        // Disclosures. Each intermediate slot must be a nonempty canonical
        // base64url Disclosure, and the number of those slots is bounded.
        // Leave the final slot to normal key-binding verification: it may be
        // empty or contain a compact KB-JWT with dots.
        if (jwtEnd < 0)
        {
            return AuthenticateResult.Fail("Invalid SD-JWT compact serialization");
        }

        var componentStart = jwtEnd + 1;
        var disclosureCount = 0;
        while (componentStart < token.Length)
        {
            var nextSeparator = token.IndexOf('~', componentStart);
            if (nextSeparator < 0)
            {
                break;
            }

            var disclosure = token.AsSpan(componentStart, nextSeparator - componentStart);
            if (disclosure.IsEmpty ||
                ++disclosureCount > Constants.MAX_DISCLOSURES ||
                disclosure.Length % 4 == 1 ||
                !HasOnlyBase64UrlCharacters(disclosure))
            {
                return AuthenticateResult.Fail("Invalid SD-JWT compact serialization");
            }

            componentStart = nextSeparator + 1;
        }

        // The final slot is either empty (no key binding) or a compact
        // KB-JWT. Reject impossible encodings without invoking a potentially
        // remote-backed verifier factory. A valid JWT is still fully checked
        // by the verifier after this cheap, allocation-free shape check.
        var keyBindingJwt = token.AsSpan(componentStart);
        if (!keyBindingJwt.IsEmpty && !HasPlausibleCompactJwt(keyBindingJwt))
        {
            return AuthenticateResult.Fail("Invalid SD-JWT compact serialization");
        }

        try
        {
            // A scheme verifier factory may perform KMS, database or network
            // work before creating the verifier. Do not invoke it for an
            // already-aborted HTTP request.
            Context.RequestAborted.ThrowIfCancellationRequested();

            // Verify the SD-JWT presentation (prefer async when available to avoid blocking caches/stores)
            VerificationResult result;
            if (_verifier is not ISdJwtVerifierFactory factory)
            {
                return AuthenticateResult.Fail(
                    "Custom SD-JWT verifiers must implement ISdJwtVerifierFactory to enforce authentication scheme VerificationOptions.");
            }

            var verifier = factory.CreateVerifier(Options.VerificationOptions);
            var asyncVerifier = verifier as ISdJwtVerifierAsync;

            if (Options.VerifiableCredential is not null)
            {
                if (asyncVerifier is null)
                {
                    return AuthenticateResult.Fail(
                        "VerifiableCredential authentication requires an ISdJwtVerifierAsync implementation.");
                }

                var vcResult = await VerifyVerifiableCredentialAsync(
                    token,
                    verifier,
                    asyncVerifier,
                    Context.RequestAborted).ConfigureAwait(false);
                if (vcResult is null)
                {
                    return AuthenticateResult.Fail("SD-JWT verification failed");
                }

                if (!vcResult.IsValid)
                {
                    Logger.LogWarning(
                        "SD-JWT VC verification failed. Errors: {Errors}",
                        string.Join(", ", vcResult.Errors));
                    return AuthenticateResult.Fail("SD-JWT verification failed");
                }

                result = vcResult.CoreResult!;
            }
            else if (Options.AsyncKeyResolver is not null || Options.UseJwksKeyResolver)
            {
                var asyncKeyResult = await VerifyWithAsyncKeyResolverAsync(
                    token,
                    verifier,
                    asyncVerifier,
                    Context.RequestAborted).ConfigureAwait(false);
                if (asyncKeyResult is null)
                {
                    return AuthenticateResult.Fail("SD-JWT verification failed");
                }

                result = asyncKeyResult;
            }
            else if (Options.KeyResolver != null)
            {
                result = asyncVerifier is not null
                    ? await asyncVerifier.TryVerifyPresentationAsync(
                        token,
                        Options.KeyResolver,
                        Options.FallbackKey,
                        Options.VerificationOptions.ExpectedHashAlgorithm,
                        Context.RequestAborted).ConfigureAwait(false)
                    : verifier.TryVerifyPresentation(
                        token,
                        Options.KeyResolver,
                        Options.FallbackKey,
                        Options.VerificationOptions.ExpectedHashAlgorithm);
            }
            else if (Options.FallbackKey != null)
            {
                result = asyncVerifier is not null
                    ? await asyncVerifier.TryVerifyPresentationAsync(
                        token,
                        Options.FallbackKey,
                        Options.VerificationOptions.ExpectedHashAlgorithm,
                        Context.RequestAborted).ConfigureAwait(false)
                    : verifier.TryVerifyPresentation(
                        token,
                        Options.FallbackKey,
                        Options.VerificationOptions.ExpectedHashAlgorithm);
            }
            else
            {
                // This should never happen due to options validation, but handle defensively
                Logger.LogError("No key resolver or fallback key configured");
                return AuthenticateResult.Fail("Authentication configuration error: no key configured");
            }

            if (!result.IsValid)
            {
                // ErrorDetails may originate from application-provided verifiers
                // or external KMS/database services. Keep it out of public
                // authentication failures and routine logs.
                Logger.LogWarning(
                    "SD-JWT verification failed. Errors: {Errors}",
                    string.Join(", ", result.Errors));

                return AuthenticateResult.Fail("SD-JWT verification failed");
            }

            // Map both JWT payload claims and disclosed claims to ClaimsPrincipal
            var claims = MapAllClaimsToPrincipal(token, result);
            var identity = new ClaimsIdentity(claims, Scheme.Name, Options.NameClaimType, Options.RoleClaimType);
            var principal = new ClaimsPrincipal(identity);

            // Create authentication ticket
            var ticket = new AuthenticationTicket(principal, Scheme.Name);

            // Save token if configured
            if (Options.SaveToken)
            {
                ticket.Properties.StoreTokens(
                [
                    new AuthenticationToken { Name = "access_token", Value = token }
                ]);
            }

            Logger.LogInformation(
                "SD-JWT authentication succeeded for user with {ClaimCount} disclosed claims",
                result.DisclosedClaims.Count);

            return AuthenticateResult.Success(ticket);
        }
        catch (InvalidOperationException ex) when (
            string.Equals(
                ex.Message,
                "Derived verifiers must override ISdJwtVerifierFactory.CreateVerifier to preserve custom verification behavior.",
                StringComparison.Ordinal))
        {
            // Preserve the library's fixed, documented migration guidance.
            // Never forward an arbitrary provider exception message.
            Logger.LogWarning("A derived SD-JWT verifier did not override its policy factory.");
            return AuthenticateResult.Fail(
                "Derived verifiers must override ISdJwtVerifierFactory.CreateVerifier to preserve custom verification behavior.");
        }
        catch (OperationCanceledException) when (Context.RequestAborted.IsCancellationRequested)
        {
            // A client-disconnected request is not an invalid credential.
            // Preserve cancellation rather than logging it as a provider error.
            throw;
        }
        catch (Exception ex)
        {
            // An exception from a custom verifier/factory may contain secrets
            // in both its message and inner exception. Log only its type.
            Logger.LogError(
                "Exception occurred during SD-JWT authentication. Type: {ExceptionType}",
                ex.GetType().Name);
            return AuthenticateResult.Fail("SD-JWT authentication failed");
        }
    }

    private async Task<SdJwtVcVerificationResult?> VerifyVerifiableCredentialAsync(
        string token,
        ISdJwtVerifier verifier,
        ISdJwtVerifierAsync asyncVerifier,
        CancellationToken cancellationToken)
    {
        if (!TryReadIssuerHeader(token, out var keyId, out var hasKeyId, out var hasX5c))
        {
            return null;
        }

        var configuredVc = Options.VerifiableCredential!;
        var effectiveVcOptions = new SdJwtVcVerificationOptions
        {
            ExpectedMediaType = configuredVc.ExpectedMediaType,
            AllowLegacyMediaType = configuredVc.AllowLegacyMediaType,
            ExpectedVct = configuredVc.ExpectedVct,
            AllowedVcts = configuredVc.AllowedVcts,
            ExpectedVctIntegrity = configuredVc.ExpectedVctIntegrity,
            RequireStatusCheck = configuredVc.RequireStatusCheck,
            RequireStatusListIssuerMatch = configuredVc.RequireStatusListIssuerMatch,
            ExpectedStatusListIssuer = configuredVc.ExpectedStatusListIssuer,
            RequireStatusListExpiration = configuredVc.RequireStatusListExpiration,
            StatusListFailureMode = configuredVc.StatusListFailureMode,
            MaxStatusListCompressedBytes = configuredVc.MaxStatusListCompressedBytes,
            MaxStatusListDecompressedBytes = configuredVc.MaxStatusListDecompressedBytes,
            StatusListReferenceTimeUtc = configuredVc.StatusListReferenceTimeUtc,
            X5cValidation = configuredVc.X5cValidation,
            CoreOptions = Options.VerificationOptions
        };

        var statusListProvider = Context.RequestServices?.GetService<IStatusListProvider>();
        var vcVerifier = new SdJwtVcVerifier(effectiveVcOptions, statusListProvider, asyncVerifier);

        // Prefer x5c when explicitly configured and present in the header (or when x5c is the sole key source).
        var onlyX5cConfigured =
            Options.KeyResolver is null &&
            Options.FallbackKey is null &&
            Options.AsyncKeyResolver is null &&
            !Options.UseJwksKeyResolver;
        if (effectiveVcOptions.X5cValidation is not null && (hasX5c || onlyX5cConfigured))
        {
            return await vcVerifier
                .TryVerifyWithX5cAsync(token, statusListVerificationKey: null, cancellationToken)
                .ConfigureAwait(false);
        }

        if (Options.AsyncKeyResolver is not null || Options.UseJwksKeyResolver)
        {
            if (hasKeyId)
            {
                var resolvedKey = await ResolveAsyncVerificationKeyAsync(keyId!, cancellationToken)
                    .ConfigureAwait(false);
                if (resolvedKey is not null)
                {
                    if (verifier is not SdJwtVerifier)
                    {
                        return null;
                    }

                    return await vcVerifier
                        .TryVerifyAsync(token, resolvedKey, cancellationToken: cancellationToken)
                        .ConfigureAwait(false);
                }

                if (Options.UseJwksKeyResolver && Options.AsyncKeyResolver is null)
                {
                    return null;
                }

                return null;
            }

            return Options.FallbackKey is not null
                ? await vcVerifier.TryVerifyAsync(token, Options.FallbackKey, cancellationToken: cancellationToken).ConfigureAwait(false)
                : null;
        }

        if (Options.KeyResolver is not null)
        {
            var keyBytes = hasKeyId
                ? Options.KeyResolver(keyId!)
                : Options.FallbackKey;

            return keyBytes is not null
                ? await vcVerifier.TryVerifyAsync(token, keyBytes, cancellationToken: cancellationToken).ConfigureAwait(false)
                : null;
        }

        return Options.FallbackKey is not null
            ? await vcVerifier.TryVerifyAsync(token, Options.FallbackKey, cancellationToken: cancellationToken).ConfigureAwait(false)
            : null;
    }

    private async Task<VerificationResult?> VerifyWithAsyncKeyResolverAsync(
        string token,
        ISdJwtVerifier verifier,
        ISdJwtVerifierAsync? asyncVerifier,
        CancellationToken cancellationToken)
    {
        if (!TryReadIssuerHeader(token, out var keyId, out var hasKeyId, out _))
        {
            return null;
        }

        if (!hasKeyId)
        {
            if (Options.FallbackKey is null)
            {
                return new VerificationResult(ErrorCode.KeyResolverMissing, "JWT has no 'kid' parameter and no fallback key was provided");
            }

            return asyncVerifier is not null
                ? await asyncVerifier.TryVerifyPresentationAsync(
                    token,
                    Options.FallbackKey,
                    Options.VerificationOptions.ExpectedHashAlgorithm,
                    cancellationToken).ConfigureAwait(false)
                : verifier.TryVerifyPresentation(
                    token,
                    Options.FallbackKey,
                    Options.VerificationOptions.ExpectedHashAlgorithm);
        }

        if (verifier is SdJwtVerifier concreteVerifier)
        {
            var resolvedKey = await ResolveAsyncVerificationKeyAsync(keyId!, cancellationToken).ConfigureAwait(false);
            if (resolvedKey is null)
            {
                return new VerificationResult(ErrorCode.KeyIdNotFound, "Key resolver could not find key for the requested kid");
            }

            return await concreteVerifier.TryVerifyPresentationAsync(
                token,
                resolvedKey,
                Options.VerificationOptions.ExpectedHashAlgorithm,
                cancellationToken).ConfigureAwait(false);
        }

        if (Options.UseJwksKeyResolver && asyncVerifier is not null)
        {
            var jwksResolver = Context.RequestServices?.GetService<IJwksKeyResolver>();
            if (jwksResolver is null)
            {
                Logger.LogError("UseJwksKeyResolver is enabled but no IJwksKeyResolver is registered in DI");
                return null;
            }

            var keyBytes = await jwksResolver.ResolveKeyBytesAsync(keyId!, cancellationToken).ConfigureAwait(false);
            if (keyBytes is null)
            {
                return new VerificationResult(ErrorCode.KeyIdNotFound, "JWKS resolver could not find key for the requested kid");
            }

            return await asyncVerifier.TryVerifyPresentationAsync(
                token,
                keyBytes,
                Options.VerificationOptions.ExpectedHashAlgorithm,
                cancellationToken).ConfigureAwait(false);
        }

        return null;
    }

    private async ValueTask<SdJwtVerificationKey?> ResolveAsyncVerificationKeyAsync(
        string keyId,
        CancellationToken cancellationToken)
    {
        if (Options.AsyncKeyResolver is not null)
        {
            return await Options.AsyncKeyResolver(keyId, cancellationToken).ConfigureAwait(false);
        }

        var jwksResolver = Context.RequestServices?.GetService<IJwksKeyResolver>();
        if (jwksResolver is null)
        {
            Logger.LogError("UseJwksKeyResolver is enabled but no IJwksKeyResolver is registered in DI");
            return null;
        }

        return await jwksResolver.ResolveVerificationKeyAsync(keyId, cancellationToken).ConfigureAwait(false);
    }

    private bool TryReadIssuerHeader(
        string presentation,
        out string? keyId,
        out bool hasKeyId,
        out bool hasX5c)
    {
        keyId = null;
        hasKeyId = false;
        hasX5c = false;

        var tildeIndex = presentation.IndexOf(Constants.COMBINED_FORMAT_SEPARATOR);
        var issuerJwt = tildeIndex < 0 ? presentation.AsSpan() : presentation.AsSpan(0, tildeIndex);
        if (!CompactJwtSplitter.TryFindSeparators(issuerJwt, out var firstDot, out _))
        {
            return false;
        }

        byte[] headerBytes;
        try
        {
            headerBytes = Base64UrlEncoder.DecodeBytes(issuerJwt[..firstDot]);
        }
        catch (Exception ex) when (ex is FormatException or ArgumentException)
        {
            return false;
        }

        if (!JoseHeaderReader.TryParse(
                headerBytes,
                extractKeyId: true,
                extractMediaType: false,
                extractX5c: false,
                out var header) ||
            header.HasInvalidOrUnsupportedParameters)
        {
            return false;
        }

        hasKeyId = header.HasKeyId;
        hasX5c = header.HasX509CertificateChain;
        if (hasKeyId)
        {
            if (header.KeyIdTooLong || header.KeyId is null)
            {
                return false;
            }

            try
            {
                KeyIdGuard.EnsureValid(header.KeyId.AsSpan());
            }
            catch (Exceptions.SdJwtException)
            {
                return false;
            }

            keyId = header.KeyId;
        }

        return true;
    }

    // Check a compact JWS without splitting/allocating its segments.
    // This is only an admission preflight; cryptographic and canonical
    // encoding validation remain the verifier's responsibility.
    private static bool HasPlausibleCompactJwt(ReadOnlySpan<char> jwt)
    {
        var firstDot = jwt.IndexOf('.');
        var lastDot = jwt.LastIndexOf('.');
        return firstDot > 0 &&
            lastDot > firstDot + 1 &&
            lastDot != jwt.Length - 1 &&
            jwt[(firstDot + 1)..lastDot].IndexOf('.') < 0 &&
            HasOnlyBase64UrlCharacters(jwt[..firstDot]) &&
            HasOnlyBase64UrlCharacters(jwt[(firstDot + 1)..lastDot]) &&
            HasOnlyBase64UrlCharacters(jwt[(lastDot + 1)..]);
    }

    // A compact JWS segment may only use the unpadded base64url alphabet.
    // Checking the text before invoking a custom verifier factory avoids
    // needless external KMS/cache calls for impossible issuer JWTs without
    // decoding buffers or changing valid presentation semantics.
    private static bool HasOnlyBase64UrlCharacters(ReadOnlySpan<char> segment)
    {
        foreach (var character in segment)
        {
            if (!char.IsAsciiLetterOrDigit(character) && character != '-' && character != '_')
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>
    /// Extracts the SD-JWT token from the Authorization header.
    /// </summary>
    /// <returns>The token string if found; otherwise, null.</returns>
    private bool TryExtractTokenFromHeader(out string? token, out bool exceedsMaxSize)
    {
        token = null;
        exceedsMaxSize = false;

        string? authorization = Request.Headers.Authorization.ToString();
        if (string.IsNullOrWhiteSpace(authorization))
        {
            return false;
        }

        // Check for "Bearer {token}" format without allocating a scheme+space string
        var scheme = Options.TokenScheme;
        if (!authorization.StartsWith(scheme, StringComparison.OrdinalIgnoreCase) ||
            authorization.Length <= scheme.Length ||
            authorization[scheme.Length] != ' ')
        {
            return false;
        }

        // Slice and trim on ReadOnlySpan<char> and enforce the 64-KiB wire ceiling
        // before materializing the token string on the managed heap.
        var tokenSpan = authorization.AsSpan(scheme.Length + 1).Trim();
        if (tokenSpan.IsEmpty || tokenSpan.IsWhiteSpace())
        {
            return false;
        }

        if (tokenSpan.Length > Constants.MAX_JWT_SIZE_BYTES ||
            (tokenSpan.Length > Constants.MAX_JWT_SIZE_BYTES / 3 &&
             System.Text.Encoding.UTF8.GetByteCount(tokenSpan) > Constants.MAX_JWT_SIZE_BYTES))
        {
            exceedsMaxSize = true;
            return false;
        }

        token = tokenSpan.ToString();
        return true;
    }

    /// <summary>
    /// Maps both JWT payload claims and disclosed claims to ASP.NET Core claims.
    /// </summary>
    /// <param name="presentation">The SD-JWT presentation string.</param>
    /// <param name="result">The verification result containing disclosed claims.</param>
    /// <returns>A list of claims for the ClaimsPrincipal.</returns>
    private List<Claim> MapAllClaimsToPrincipal(string presentation, VerificationResult result)
    {
        var claims = new List<Claim>();

        // A verifier reporting success is not enough to issue an authentication
        // ticket if the issuer's payload cannot be projected. In particular,
        // swallowing a JSON/decoder failure here would authenticate a principal
        // missing its always-visible claims.
        // Only the issuer JWT payload is needed; do not copy disclosures.
        var jwtEnd = presentation.IndexOf('~');
        var jwt = presentation.AsSpan(0, jwtEnd >= 0 ? jwtEnd : presentation.Length);
        var firstDot = jwt.IndexOf('.');
        var lastDot = jwt.LastIndexOf('.');
        if (firstDot <= 0 || lastDot <= firstDot + 1 ||
            lastDot == jwt.Length - 1 ||
            jwt[(firstDot + 1)..lastDot].IndexOf('.') >= 0)
        {
            throw new JsonException("Verified JWT has an invalid compact payload.");
        }

        using var payloadLease = Base64UrlEncoder.DecodeUtf8Pooled(jwt[(firstDot + 1)..lastDot]);
        using var payloadDocument = JsonDocument.Parse(payloadLease.Memory);
        var payload = payloadDocument.RootElement;
        if (payload.ValueKind != JsonValueKind.Object ||
            JsonObjectMemberGuard.HasInvalidOrDuplicateNamesRecursively(payload))
        {
            throw new JsonException("Verified JWT payload must be a JSON object with unique, valid member names.");
        }

        HashSet<string>? payloadArrayClaimNames = null;
        foreach (var property in payload.EnumerateObject())
        {
            // Skip SD-JWT-specific claims
            if (property.Name is "_sd" or "_sd_alg" or "cnf")
            {
                continue;
            }

            if (property.Value.ValueKind == JsonValueKind.Array)
            {
                payloadArrayClaimNames ??= [with(StringComparer.Ordinal)];
                _ = payloadArrayClaimNames.Add(property.Name);
            }

            AddClaimFromJsonElement(claims, property.Name, property.Value);
        }

        // Add disclosed claims (selectively revealed claims)
        foreach (var (claimName, claimValue) in result.DisclosedClaims)
        {
            // Defense-in-depth: never project SD-JWT protocol control members onto ClaimsPrincipal.
            if (claimName is "_sd" or "_sd_alg" or "cnf")
            {
                continue;
            }

            AddClaimFromJsonElement(claims, claimName, claimValue);

            // Also project selectively disclosed top-level array elements under
            // their base claim name so role/array checks (e.g. IsInRole) match
            // while retaining indexed paths for backwards compatibility.
            if (payloadArrayClaimNames is not null &&
                (result.StructuralArrayElementPaths is null || result.StructuralArrayElementPaths.Contains(claimName)) &&
                TryGetTopLevelArrayBaseName(claimName, out var baseName) &&
                payloadArrayClaimNames.Contains(baseName))
            {
                claims.Add(new Claim(baseName, FormatClaimValue(claimValue)));
            }
        }

        return claims;
    }

    private static bool TryGetTopLevelArrayBaseName(string claimName, out string baseName)
    {
        var openBracket = claimName.IndexOf('[');
        if (openBracket > 0 && claimName.EndsWith(']'))
        {
            var candidate = claimName[..openBracket];
            if (!candidate.Contains('.'))
            {
                var indexSpan = claimName.AsSpan(openBracket + 1, claimName.Length - openBracket - 2);
                if (int.TryParse(indexSpan, NumberStyles.None, CultureInfo.InvariantCulture, out var index) && index >= 0)
                {
                    baseName = candidate;
                    return true;
                }
            }
        }

        baseName = string.Empty;
        return false;
    }

    /// <summary>
    /// Adds a claim from a JSON element, handling different value types and arrays.
    /// </summary>
    private static void AddClaimFromJsonElement(List<Claim> claims, string claimName, JsonElement claimValue)
    {
        // Handle array claims (roles, scopes, etc.) - add each non-placeholder element as separate claim
        if (claimValue.ValueKind is JsonValueKind.Array)
        {
            foreach (var arrayElement in claimValue.EnumerateArray())
            {
                if (IsArrayPlaceholder(arrayElement))
                {
                    continue;
                }

                claims.Add(new Claim(claimName, FormatClaimValue(arrayElement)));
            }

            return;
        }

        claims.Add(new Claim(claimName, FormatClaimValue(claimValue)));
    }

    private static string FormatClaimValue(JsonElement claimValue) =>
        claimValue.ValueKind switch
        {
            JsonValueKind.String => claimValue.GetString() ?? string.Empty,
            JsonValueKind.Number => claimValue.ToString(),
            JsonValueKind.True => "true",
            JsonValueKind.False => "false",
            JsonValueKind.Null => string.Empty,
            JsonValueKind.Object => SerializeWithoutSdControlMembers(claimValue),
            JsonValueKind.Array => SerializeWithoutSdControlMembers(claimValue),
            JsonValueKind.Undefined => string.Empty,
            _ => claimValue.ToString()
        };

    private static bool IsArrayPlaceholder(JsonElement element)
    {
        if (element.ValueKind != JsonValueKind.Object || !element.TryGetProperty("...", out _))
        {
            return false;
        }

        var enumerator = element.EnumerateObject();
        return enumerator.MoveNext() && !enumerator.MoveNext();
    }

    private static string SerializeWithoutSdControlMembers(JsonElement element)
    {
        using var buffer = PooledByteBufferWriter.Rent(256);
        using (var writer = new Utf8JsonWriter(buffer))
        {
            WriteWithoutSdControlMembers(writer, element);
        }

        return System.Text.Encoding.UTF8.GetString(buffer.WrittenSpan);
    }

    private static void WriteWithoutSdControlMembers(Utf8JsonWriter writer, JsonElement element)
    {
        switch (element.ValueKind)
        {
            case JsonValueKind.Object:
                writer.WriteStartObject();
                foreach (var property in element.EnumerateObject())
                {
                    if (property.Name == "_sd")
                    {
                        continue;
                    }

                    writer.WritePropertyName(property.Name);
                    WriteWithoutSdControlMembers(writer, property.Value);
                }

                writer.WriteEndObject();
                break;

            case JsonValueKind.Array:
                writer.WriteStartArray();
                foreach (var item in element.EnumerateArray())
                {
                    if (IsArrayPlaceholder(item))
                    {
                        continue;
                    }

                    WriteWithoutSdControlMembers(writer, item);
                }

                writer.WriteEndArray();
                break;

            case JsonValueKind.Undefined:
            case JsonValueKind.String:
            case JsonValueKind.Number:
            case JsonValueKind.True:
            case JsonValueKind.False:
            case JsonValueKind.Null:
            default:
                element.WriteTo(writer);
                break;
        }
    }

    /// <summary>
    /// Handles authentication challenges (401 Unauthorized).
    /// Returns a minimal challenge response for API scenarios.
    /// </summary>
    /// <param name="properties">Authentication properties.</param>
    /// <returns>A task representing the asynchronous operation.</returns>
    protected override Task HandleChallengeAsync(AuthenticationProperties properties)
    {
        // Request.Host can originate from an untrusted header. Encode it as a
        // quoted-string so it cannot add a second authentication parameter.
        var host = Request.Host.Value ?? string.Empty;
        var hasUnsafeRealmChar = false;
        for (var i = 0; i < host.Length; i++)
        {
            if (host[i] < 0x20 || host[i] > 0x7E)
            {
                hasUnsafeRealmChar = true;
                break;
            }
        }

        if (hasUnsafeRealmChar)
        {
            // realm is optional; omit it rather than emit an invalid or non-ASCII header.
            Response.Headers.WWWAuthenticate = Options.TokenScheme;
        }
        else
        {
            var escapedRealm = host.Replace("\\", "\\\\", StringComparison.Ordinal)
                .Replace("\"", "\\\"", StringComparison.Ordinal);
            Response.Headers.WWWAuthenticate = $"{Options.TokenScheme} realm=\"{escapedRealm}\"";
        }
        Response.StatusCode = 401;
        return Task.CompletedTask;
    }

    /// <summary>
    /// Handles forbidden access (403 Forbidden).
    /// Returns a minimal forbidden response for API scenarios.
    /// </summary>
    /// <param name="properties">Authentication properties.</param>
    /// <returns>A task representing the asynchronous operation.</returns>
    protected override Task HandleForbiddenAsync(AuthenticationProperties properties)
    {
        Response.StatusCode = 403;
        return Task.CompletedTask;
    }
}
