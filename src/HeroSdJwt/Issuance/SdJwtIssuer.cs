using HeroSdJwt.Cryptography;
using HeroSdJwt.Models;
using HeroSdJwt.Presentation;
using HeroSdJwt.Verification;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using Constants = HeroSdJwt.Primitives.Constants;
using HashAlgorithm = HeroSdJwt.Primitives.HashAlgorithm;
using SignatureAlgorithm = HeroSdJwt.Primitives.SignatureAlgorithm;

namespace HeroSdJwt.Issuance;

/// <summary>
/// Creates SD-JWTs with selectively disclosable claims.
/// </summary>
/// <remarks>
/// Initializes a new instance of the <see cref="SdJwtIssuer"/> class with dependencies.
/// For simple usage: new SdJwtIssuer(new DisclosureGenerator(), new DigestCalculator(), new EcPublicKeyConverter(), new JwtSigner())
/// </remarks>
/// <param name="_disclosureGenerator">The disclosure generator.</param>
/// <param name="_digestCalculator">The digest calculator.</param>
/// <param name="ecPublicKeyConverter">The EC public key converter.</param>
/// <param name="_jwtSigner">The JWT signer.</param>
public sealed class SdJwtIssuer(
    IDisclosureGenerator _disclosureGenerator,
    IDigestCalculator _digestCalculator,
    IEcPublicKeyConverter ecPublicKeyConverter,
    IJwtSigner _jwtSigner) : ISdJwtIssuer
{
    // A lazy source can repeat the same selector forever without increasing
    // the deduplicated list. Bound total enumeration independently of the
    // number of distinct disclosures or the 100-disclosure presentation limit.
    private const int MAX_SELECTOR_ENTRIES = 1_000_000;

    private readonly IDisclosureGenerator _disclosureGenerator = _disclosureGenerator ?? throw new ArgumentNullException(nameof(_disclosureGenerator));
    private readonly IDigestCalculator _digestCalculator = _digestCalculator ?? throw new ArgumentNullException(nameof(_digestCalculator));
    private readonly IEcPublicKeyConverter _ecPublicKeyConverter = ecPublicKeyConverter ?? throw new ArgumentNullException(nameof(ecPublicKeyConverter));
    private readonly IJwtSigner _jwtSigner = _jwtSigner ?? throw new ArgumentNullException(nameof(_jwtSigner));

    /// <summary>
    /// Creates an SD-JWT with the specified claims and selective disclosure settings.
    /// </summary>
    /// <param name="claims">All claims to include in the JWT.</param>
    /// <param name="selectivelyDisclosableClaims">Claims that should be selectively disclosable. At most one million input entries are accepted, including duplicates.</param>
    /// <param name="signingKey">The signing key for JWT signature (format depends on algorithm).</param>
    /// <param name="hashAlgorithm">The hash algorithm for disclosure digests.</param>
    /// <param name="signatureAlgorithm">The signature algorithm for JWT signing (default: HS256).</param>
    /// <param name="holderPublicKey">Optional holder public key for key binding (cnf claim).</param>
    /// <param name="decoyDigestCount">Number of decoy digests to add for privacy protection (default: 0). Per SD-JWT spec section 4.2.5, decoy digests prevent claim enumeration.</param>
    /// <param name="keyId">Optional key identifier (kid) to include in JWT header for key rotation support (RFC 7515 Section 4.1.4).</param>
    /// <returns>The created SD-JWT.</returns>
    /// <exception cref="ArgumentOutOfRangeException">Thrown when <paramref name="decoyDigestCount"/> is negative or cannot fit in a JWT.</exception>
    public SdJwt CreateSdJwt(
        Dictionary<string, object> claims,
        IEnumerable<string> selectivelyDisclosableClaims,
        byte[] signingKey,
        HashAlgorithm hashAlgorithm,
        SignatureAlgorithm signatureAlgorithm = SignatureAlgorithm.HS256,
        byte[]? holderPublicKey = null,
        int decoyDigestCount = 0,
        string? keyId = null) =>
        CreateSdJwt(claims, selectivelyDisclosableClaims, signingKey, hashAlgorithm,
            signatureAlgorithm, holderPublicKey, decoyDigestCount, keyId, addDefaultExpiration: true);

    /// <summary>
    /// Creates an SD-JWT with an explicit policy for adding a default expiration.
    /// </summary>
    /// <remarks>
    /// Disabling the implicit expiration requires an application-enforced credential
    /// lifetime. Any explicit exp claim is still validated and retained.
    /// The original overload and ISdJwtIssuer contract always add the default.
    /// </remarks>
    /// <param name="claims">All claims to include in the JWT.</param>
    /// <param name="selectivelyDisclosableClaims">Claim paths to selectively disclose.</param>
    /// <param name="signingKey">Signing key.</param>
    /// <param name="hashAlgorithm">Disclosure digest algorithm.</param>
    /// <param name="signatureAlgorithm">JWT signature algorithm.</param>
    /// <param name="holderPublicKey">Optional holder public key.</param>
    /// <param name="decoyDigestCount">Number of privacy decoy digests.</param>
    /// <param name="keyId">Optional JOSE key identifier.</param>
    /// <param name="addDefaultExpiration">Whether to add an exp claim, defaulting to five minutes from issuance, when one is absent.</param>
    /// <returns>The issued SD-JWT.</returns>
    public SdJwt CreateSdJwt(
        Dictionary<string, object> claims,
        IEnumerable<string> selectivelyDisclosableClaims,
        byte[] signingKey,
        HashAlgorithm hashAlgorithm,
        SignatureAlgorithm signatureAlgorithm,
        byte[]? holderPublicKey,
        int decoyDigestCount,
        string? keyId,
        bool addDefaultExpiration)
    {
        ArgumentNullException.ThrowIfNull(signingKey);
        return CreateSdJwtCore(
            claims,
            selectivelyDisclosableClaims,
            signingKey,
            signingKeyHandle: null,
            hashAlgorithm,
            signatureAlgorithm,
            holderPublicKey,
            decoyDigestCount,
            keyId,
            addDefaultExpiration);
    }

    internal SdJwt CreateSdJwt(
        Dictionary<string, object> claims,
        IEnumerable<string> selectivelyDisclosableClaims,
        byte[] signingKey,
        HashAlgorithm hashAlgorithm,
        SignatureAlgorithm signatureAlgorithm,
        byte[]? holderPublicKey,
        int decoyDigestCount,
        string? keyId,
        bool addDefaultExpiration,
        string? mediaType,
        IReadOnlyList<string>? x5cChain = null)
    {
        ArgumentNullException.ThrowIfNull(signingKey);
        return CreateSdJwtCore(
            claims,
            selectivelyDisclosableClaims,
            signingKey,
            signingKeyHandle: null,
            hashAlgorithm,
            signatureAlgorithm,
            holderPublicKey,
            decoyDigestCount,
            keyId,
            addDefaultExpiration,
            mediaType,
            x5cChain);
    }

    internal SdJwt CreateSdJwt(
        Dictionary<string, object> claims,
        IEnumerable<string> selectivelyDisclosableClaims,
        SdJwtSigningKey signingKeyHandle,
        HashAlgorithm hashAlgorithm,
        byte[]? holderPublicKey,
        int decoyDigestCount,
        string? keyId,
        bool addDefaultExpiration,
        string? mediaType = null,
        IReadOnlyList<string>? x5cChain = null)
    {
        ArgumentNullException.ThrowIfNull(signingKeyHandle);
        return CreateSdJwtCore(
            claims,
            selectivelyDisclosableClaims,
            signingKey: null,
            signingKeyHandle,
            hashAlgorithm,
            signingKeyHandle.Algorithm,
            holderPublicKey,
            decoyDigestCount,
            keyId,
            addDefaultExpiration,
            mediaType,
            x5cChain);
    }

    private SdJwt CreateSdJwtCore(
        Dictionary<string, object> claims,
        IEnumerable<string> selectivelyDisclosableClaims,
        byte[]? signingKey,
        SdJwtSigningKey? signingKeyHandle,
        HashAlgorithm hashAlgorithm,
        SignatureAlgorithm signatureAlgorithm,
        byte[]? holderPublicKey,
        int decoyDigestCount,
        string? keyId,
        bool addDefaultExpiration,
        string? mediaType = null,
        IReadOnlyList<string>? x5cChain = null)
    {
        ArgumentNullException.ThrowIfNull(claims);
        ArgumentNullException.ThrowIfNull(selectivelyDisclosableClaims);
        if (hashAlgorithm is not (HashAlgorithm.Sha256 or HashAlgorithm.Sha384 or HashAlgorithm.Sha512))
        {
            throw new ArgumentOutOfRangeException(nameof(hashAlgorithm), hashAlgorithm, "Hash algorithm must be Sha256, Sha384, or Sha512.");
        }
        ArgumentOutOfRangeException.ThrowIfNegative(decoyDigestCount, nameof(decoyDigestCount));
        ArgumentOutOfRangeException.ThrowIfGreaterThan(
            decoyDigestCount, DecoyDigestGenerator.MAXIMUM_DECOY_DIGESTS, nameof(decoyDigestCount));

        // Normalize to case-sensitive JSON names and snapshot non-scalar values once
        // to eliminate double-enumeration TOCTOU and unbounded lazy IEnumerable DoS.
        var modifiedClaims = new Dictionary<string, object>(claims.Count, StringComparer.Ordinal);
        foreach (var kvp in claims)
        {
            if (kvp.Value is null or string or bool or int or long or double or decimal or float or short or byte or sbyte or ushort or uint or ulong or Guid or DateTime or DateTimeOffset or Uri)
            {
                modifiedClaims[kvp.Key] = kvp.Value!;
            }
            else if (kvp.Value is JsonElement je)
            {
                if (je.ValueKind == JsonValueKind.Undefined)
                {
                    throw new ArgumentException("Claim value cannot be an undefined JsonElement.", nameof(claims));
                }

                modifiedClaims[kvp.Key] = je.Clone();
            }
            else
            {
                try
                {
                    using var snapshotDoc = JwtSigner.SerializeClaimValueDocument(kvp.Value);
                    modifiedClaims[kvp.Key] = snapshotDoc.RootElement.Clone();
                }
                catch (InvalidOperationException ex)
                {
                    throw new ArgumentException(
                        $"Claim '{kvp.Key}' exceeds maximum nesting depth or contains a circular reference.",
                        nameof(claims),
                        ex);
                }
            }
        }

        // Default to short-lived credentials without mutating the caller's
        // dictionary. RFC 9901 permits application profiles to manage lifetime
        // separately, but only an explicit issuer opt-out may omit exp.
        var hasExplicitExpiration = modifiedClaims.TryGetValue("exp", out var expClaim);
        if (!hasExplicitExpiration && addDefaultExpiration)
        {
            expClaim = DateTimeOffset.UtcNow.AddMinutes(5).ToUnixTimeSeconds();
        }

        if (hasExplicitExpiration)
        {
            if (expClaim is int)
            {
                // Every Int32 Unix timestamp is in the supported NumericDate range.
            }
            else if (expClaim is long expSeconds)
            {
                if (expSeconds < DateTimeOffset.MinValue.ToUnixTimeSeconds() ||
                    expSeconds > DateTimeOffset.MaxValue.ToUnixTimeSeconds())
                {
                    throw new ArgumentException(
                        "The 'exp' claim must be a representable numeric Unix timestamp (seconds since epoch).",
                        nameof(claims));
                }
            }
            else
            {
                try
                {
                    using var expDocument = JwtSigner.SerializeClaimValueDocument(expClaim);
                    if (!NumericDateParser.TryParseUnixTicks(expDocument.RootElement, out _))
                    {
                        throw new ArgumentException(
                            "The 'exp' claim must be a representable numeric Unix timestamp (seconds since epoch).",
                            nameof(claims));
                    }
                }
                catch (Exception ex) when (ex is ArgumentException or JsonException or NotSupportedException or InvalidOperationException)
                {
                    if (ex is ArgumentException argEx && argEx.ParamName == nameof(claims))
                    {
                        throw;
                    }

                    throw new ArgumentException(
                        "The 'exp' claim must be a numeric Unix timestamp (seconds since epoch).",
                        nameof(claims),
                        ex);
                }
            }
        }

        // Repeated selectors should not be retained just to remove them later.
        // Enumerate the caller's sequence once and keep only first occurrences
        // in ordinal order. Issuance deliberately supports more than 100
        // distinct disclosures: that limit applies to a single presentation.
        var selectiveClaimsList = new List<string>();
        HashSet<string>? seenPaths = null;
        var selectorEntryCount = 0;
        foreach (var path in selectivelyDisclosableClaims)
        {
            if (++selectorEntryCount > MAX_SELECTOR_ENTRIES)
            {
                throw new ArgumentException(
                    $"Selectively disclosable claim sequence exceeds {MAX_SELECTOR_ENTRIES} entries.",
                    nameof(selectivelyDisclosableClaims));
            }

            ArgumentNullException.ThrowIfNull(path);

            if (selectiveClaimsList.Count == 0)
            {
                selectiveClaimsList.Add(path);
                continue;
            }

            seenPaths ??= new HashSet<string>([selectiveClaimsList[0]], StringComparer.Ordinal);
            if (seenPaths.Add(path))
            {
                selectiveClaimsList.Add(path);
            }
        }

        try
        {
            // Parse claim specifications to separate simple claims from array elements
            // RFC 7519 allows absolute URI claim names, including URNs that
            // contain dots but no slash. Treat URI selectors as literal
            // top-level members; ordinary nested and array paths are unchanged.
            var parsedClaims = selectiveClaimsList.Select(path =>
            {
                ArgumentNullException.ThrowIfNull(path);
                if (Uri.TryCreate(path, UriKind.Absolute, out _))
                {
                    return ClaimPath.ForLiteralTopLevelName(path);
                }

                // JSON member names are opaque. A literal top-level key such as
                // "account.tier" or "employee[status]" is not necessarily a
                // nested path or array selector.
                var pathSeparator = path.IndexOfAny(['.', '[']);
                if (pathSeparator >= 0 && modifiedClaims.ContainsKey(path))
                {
                    // If the structural base also exists, silently interpreting
                    // the selector as either meaning could disclose the other
                    // permanently visible top-level claim. Fail closed.
                    if (modifiedClaims.ContainsKey(path[..pathSeparator]))
                    {
                        throw new ArgumentException(
                            $"Claim selector '{path}' is ambiguous between a top-level member and a nested or array path.",
                            nameof(selectivelyDisclosableClaims));
                    }

                    return ClaimPath.ForLiteralTopLevelName(path);
                }

                return ClaimPath.Parse(path);
            }).ToList();

            // Validate that security-critical claims are not selectively disclosable
            // Per SD-JWT spec section 5.3: "An Issuer MUST NOT allow any content to be
            // selectively disclosable that is critical for evaluating the SD-JWT's authenticity or validity"
            // Even one disclosed array element would conceal part of a
            // security-critical claim such as an RFC 7519 audience array.
            var reservedClaimsInList = parsedClaims
                .Where(p => Constants.IsReservedClaim(p.BaseName))
                .Select(p => p.BaseName)
                .ToList();

            if (reservedClaimsInList.Any())
            {
                throw new ArgumentException(
                    $"The following security-critical claims cannot be selectively disclosable: {string.Join(", ", reservedClaimsInList)}. " +
                    "Per SD-JWT specification section 5.3, claims like iss, aud, exp, nbf, cnf, iat, sub, jti, _sd, and _sd_alg " +
                    "are critical for evaluating authenticity and validity and must remain visible in the JWT payload.",
                    nameof(selectivelyDisclosableClaims));
            }

            // Validate the caller's original claim tree before selective
            // disclosure processing can remove a reserved member from it.
            foreach (var claim in modifiedClaims)
            {
                // A caller must never choose disclosure digests for the issuer
                // to sign. Otherwise they can later reveal arbitrary claims
                // that the issuer never selected for disclosure.
                if (claim.Key is Constants.SD_CLAIM_NAME or "...")
                {
                    throw new ArgumentException(
                        $"The claim '{claim.Key}' is reserved for issuer-generated SD-JWT disclosure references.",
                        nameof(claims));
                }

                if (claim.Key == Constants.SD_ALG_CLAIM_NAME)
                {
                    throw new ArgumentException(
                        $"The claim '{Constants.SD_ALG_CLAIM_NAME}' is reserved for internal use and cannot be explicitly set. " +
                        "The hash algorithm is specified via the hashAlgorithm parameter.",
                        nameof(claims));
                }

                ValidateRegisteredClaimRepresentation(claim.Key, claim.Value);
                ValidateNoUntrustedSdControlMembers(claim.Value, claim.Key);
            }

            // A requested top-level disclosure policy must be applied in full.
            // Missing simple claims and array bases were previously ignored,
            // allowing the issuer to sign a credential without the requested
            // redaction. Nested paths have their own structural validation.
            foreach (var claimPath in parsedClaims)
            {
                if (!claimPath.IsNested && !modifiedClaims.ContainsKey(claimPath.BaseName))
                {
                    throw new ArgumentException(
                        $"Cannot selectively disclose '{claimPath.OriginalSpec}': claim '{claimPath.BaseName}' does not exist.",
                        nameof(selectivelyDisclosableClaims));
                }
            }

            // Step 1: Generate disclosures for selectively disclosable claims
            var disclosures = new List<string>();
            var digests = new List<string>();

            // Categorize claims by type
            var simpleTopLevelClaims = new List<ClaimPath>();
            var nestedClaims = new List<ClaimPath>();
            var arrayElementsToDisclose = new Dictionary<string, HashSet<int>>();

            foreach (var claimPath in parsedClaims)
            {
                if (claimPath.IsArrayElement)
                {
                    // Track array element for later processing
                    if (!arrayElementsToDisclose.ContainsKey(claimPath.BaseName))
                    {
                        arrayElementsToDisclose[claimPath.BaseName] = [];
                    }
                    _ = arrayElementsToDisclose[claimPath.BaseName].Add(claimPath.ArrayIndex!.Value);
                }
                else if (claimPath.IsNested)
                {
                    // Nested property - process separately
                    nestedClaims.Add(claimPath);
                }
                else
                {
                    // Simple top-level claim
                    simpleTopLevelClaims.Add(claimPath);
                }
            }

            // Redact nested claims and build objects with _sd arrays before wrapping parents.
            // The generated default belongs to the issued payload only.
            if (!hasExplicitExpiration && addDefaultExpiration)
            {
                modifiedClaims["exp"] = expClaim!;
            }

            if (nestedClaims.Count > 0)
            {
                var nestedProcessor = new NestedClaimProcessor(_disclosureGenerator, _digestCalculator);
                modifiedClaims = nestedProcessor.ProcessNestedClaims(
                    modifiedClaims,
                    nestedClaims,
                    hashAlgorithm,
                    disclosures);
            }

            // Step 2: Process array elements and generate their disclosures
            // This modifies the claims dictionary to replace selectively disclosable array elements with placeholders

            foreach (var (arrayClaimName, indicesToDisclose) in arrayElementsToDisclose)
            {
                // Validated above: the selected array base must exist.
                var arrayValue = modifiedClaims[arrayClaimName];

                // Convert to JsonElement using the signer's AOT-safe Utf8JsonWriter path.
                var arrayElement = JwtSigner.ToJsonElement(arrayValue, out var arrayDoc);
                using (arrayDoc)
                {
                    if (arrayElement.ValueKind != JsonValueKind.Array)
                    {
                        throw new ArgumentException(
                            $"Claim '{arrayClaimName}' is specified with array index syntax (e.g., '{arrayClaimName}[0]'), " +
                            "but the actual value is not an array.",
                            nameof(selectivelyDisclosableClaims));
                    }

                    var arrayLength = arrayElement.GetArrayLength();

                    // Validate all indices are within bounds
                    foreach (var index in indicesToDisclose)
                    {
                        if (index >= arrayLength)
                        {
                            throw new ArgumentException(
                                $"Array index {index} is out of bounds for claim '{arrayClaimName}' which has {arrayLength} elements.",
                                nameof(selectivelyDisclosableClaims));
                        }
                    }

                    // Build new array with placeholders for selectively disclosable elements
                    var newArray = new List<object>();

                    for (int i = 0; i < arrayLength; i++)
                    {
                        if (indicesToDisclose.Contains(i))
                        {
                            // This element should be selectively disclosable
                            var elementValue = arrayElement[i];

                            // Generate array element disclosure (2-element format)
                            var disclosure = _disclosureGenerator.GenerateArrayElementDisclosure(elementValue);
                            disclosures.Add(disclosure);

                            // The array placeholder is the sole signed reference to this
                            // Disclosure (RFC 9901). Mirroring its digest into the
                            // top-level _sd array would create a forbidden duplicate.
                            var digest = _digestCalculator.ComputeDigest(disclosure, hashAlgorithm);

                            // Replace element with placeholder
                            newArray.Add(new Dictionary<string, string>
                            {
                                { "...", digest }
                            });
                        }
                        else
                        {
                            // Keep an independent JSON value without a reflection-based roundtrip.
                            // Preserve the existing JSON null -> CLR null payload representation.
                            var elementValue = arrayElement[i];
                            newArray.Add(elementValue.ValueKind == JsonValueKind.Null ? null! : elementValue.Clone());
                        }
                    }

                    // Replace the original array with the modified one
                    modifiedClaims[arrayClaimName] = newArray;
                }
            }

            // Wrap fully selective parent claims only after redacting their nested children
            foreach (var claimPath in simpleTopLevelClaims)
            {
                if (modifiedClaims.TryGetValue(claimPath.BaseName, out var claimValue))
                {
                    // Convert claim value using the signer's AOT-safe Utf8JsonWriter path.
                    var jsonElement = JwtSigner.ToJsonElement(claimValue, out var claimDoc);
                    string disclosure;
                    using (claimDoc)
                    {
                        disclosure = _disclosureGenerator.GenerateDisclosure(claimPath.BaseName, jsonElement);
                    }

                    disclosures.Add(disclosure);

                    // Compute digest
                    var digest = _digestCalculator.ComputeDigest(disclosure, hashAlgorithm);
                    digests.Add(digest);
                }
            }

            // Add decoy digests for privacy protection if requested, and always
            // CSPRNG-shuffle _sd digests per RFC 9901 §4.2.5 / §9.8 to avoid leaking schema order.
            if (decoyDigestCount > 0)
            {
                var _decoyGenerator = new DecoyDigestGenerator(_digestCalculator);
                var decoyDigests = _decoyGenerator.GenerateDecoyDigests(decoyDigestCount, hashAlgorithm);
                digests = _decoyGenerator.InterleaveDecoys(digests, decoyDigests);
            }
            else if (digests.Count > 1)
            {
                for (var i = digests.Count - 1; i > 0; i--)
                {
                    var j = RandomNumberGenerator.GetInt32(i + 1);
                    (digests[i], digests[j]) = (digests[j], digests[i]);
                }
            }

            // Step 3: Build JWT payload
            var payload = new Dictionary<string, object>();

            // Get list of top-level claim names that are fully selectively disclosable
            // (not nested properties, which modify the base object instead)
            var fullySelectiveClaimNames = simpleTopLevelClaims
                .Select(p => p.BaseName)
                .ToHashSet();

            // Add non-selective claims, modified arrays, and objects with nested _sd
            foreach (var claim in modifiedClaims)
            {
                if (!fullySelectiveClaimNames.Contains(claim.Key))
                {
                    payload[claim.Key] = claim.Value;
                }
            }

            // Add SD-JWT specific claims
            if (digests.Count > 0)
            {
                payload[Constants.SD_CLAIM_NAME] = digests;
            }

            payload[Constants.SD_ALG_CLAIM_NAME] = Constants.HashAlgorithmNames[hashAlgorithm];

            // Add cnf claim if holder public key is provided (for key binding)
            // Per RFC 7800 and SD-JWT spec section 4.3, use proper JWK format
            if (holderPublicKey != null)
            {
                if (modifiedClaims.ContainsKey("cnf"))
                {
                    throw new ArgumentException(
                        "Cannot specify both a 'cnf' claim and a holder public key.",
                        nameof(claims));
                }

                var jwk = _ecPublicKeyConverter.ToJwk(holderPublicKey);
                payload["cnf"] = new Dictionary<string, object>
                {
                    { "jwk", jwk }
                };
            }

            // Step 3: Create JWT using reusable handle or raw key bytes
            string jwt;
            if (signingKeyHandle is not null)
            {
                if (_jwtSigner is not JwtSigner concreteSigner)
                {
                    throw new NotSupportedException("Custom IJwtSigner implementations do not support SdJwtSigningKey handles.");
                }

                jwt = concreteSigner.CreateJwt(payload, signingKeyHandle, keyId, mediaType, x5cChain);
            }
            else if (mediaType is not null || x5cChain is { Count: > 0 })
            {
                if (_jwtSigner is not JwtSigner concreteSigner)
                {
                    throw new NotSupportedException("Custom IJwtSigner implementations do not support custom JOSE 'typ' or 'x5c' parameters.");
                }

                jwt = concreteSigner.CreateJwt(payload, signingKey!, signatureAlgorithm, keyId, mediaType, x5cChain);
            }
            else
            {
                jwt = _jwtSigner.CreateJwt(payload, signingKey!, signatureAlgorithm, keyId);
            }

            // Step 4: Compute claim path mapping for presentation performance optimization
            // This caches the mapping at issuance time to avoid recomputation on every presentation
            var claimPathMapper = new DisclosureClaimPathMapper(_digestCalculator, new DisclosureParser());

            // Create temporary SdJwt to compute the mapping
            var tempSdJwt = new SdJwt(jwt, disclosures, hashAlgorithm);
            var claimPathMapping = claimPathMapper.BuildClaimPathMapping(tempSdJwt);

            // Step 5: Create final SdJwt object with cached mapping
            var sdJwt = SdJwt.CreateIssuedWithClaimPathMapping(jwt, disclosures, hashAlgorithm, claimPathMapping);

            return sdJwt;
        }
        catch
        {
            throw;
        }
    }

    /// <summary>
    /// Refuse registered JWT claims whose JSON shapes are invalid before
    /// signing. Otherwise the issuer can mint a token that this library's
    /// own verifier (and RFC 7519 conforming consumers) must reject.
    /// </summary>
    private static void ValidateRegisteredClaimRepresentation(string claimName, object? claimValue)
    {
        if (claimName == "cnf")
        {
            using var cnfDoc = JwtSigner.SerializeClaimValueDocument(claimValue);
            var cnf = cnfDoc.RootElement;
            if (cnf.ValueKind != JsonValueKind.Object)
            {
                throw new ArgumentException("The 'cnf' claim must be a JSON object.", "claims");
            }

            if (cnf.TryGetProperty("_sd", out _))
            {
                throw new ArgumentException("The 'cnf' claim must not contain an '_sd' array.", "claims");
            }

            if (cnf.TryGetProperty("jwk", out var jwkElement))
            {
                if (cnf.TryGetProperty("jwe", out _) ||
                    cnf.TryGetProperty("jku", out _) ||
                    cnf.TryGetProperty("kid", out _) ||
                    cnf.TryGetProperty("jkt", out _) ||
                    cnf.TryGetProperty("x5t#S256", out _))
                {
                    throw new ArgumentException("The 'cnf' claim must contain only one holder key confirmation method.", "claims");
                }

                if (jwkElement.ValueKind != JsonValueKind.Object)
                {
                    throw new ArgumentException("The 'cnf.jwk' member must be a JSON object per RFC 7800.", "claims");
                }

                if (jwkElement.TryGetProperty("d", out _) || jwkElement.TryGetProperty("k", out _))
                {
                    throw new ArgumentException("The 'cnf.jwk' member must not contain private or symmetric key material.", "claims");
                }
            }

            return;
        }

        if (claimName is not ("iss" or "sub" or "jti" or "aud" or "nbf" or "iat"))
        {
            return;
        }

        // Common primitive claims already have their exact wire representation,
        // so avoid an extra JSON serialization in the issuance hot path.
        if (claimValue is string && (claimName is "iss" or "sub" or "jti" or "aud"))
        {
            return;
        }

        if (claimName is "nbf" or "iat")
        {
            if (claimValue is int)
            {
                return; // Every Int32 second is in the supported NumericDate range.
            }

            if (claimValue is long seconds &&
                seconds >= DateTimeOffset.MinValue.ToUnixTimeSeconds() &&
                seconds <= DateTimeOffset.MaxValue.ToUnixTimeSeconds())
            {
                return;
            }
        }

        // Examine what the signer actually writes, not JsonSerializer's
        // representation of the CLR value. JwtSigner supports values such as
        // multidimensional arrays that JsonSerializer cannot serialize.
        using var document = JwtSigner.SerializeClaimValueDocument(claimValue);
        var element = document.RootElement;

        var valid = claimName switch
        {
            "iss" or "sub" or "jti" => element.ValueKind == JsonValueKind.String,
            "aud" => HasValidAudienceShape(element),
            "nbf" or "iat" => NumericDateParser.TryParseUnixTicks(element, out _),
            _ => true
        };

        if (!valid)
        {
            throw new ArgumentException(
                $"The '{claimName}' claim has an invalid RFC 7519 JSON representation.",
                "claims");
        }
    }

    private static bool HasValidAudienceShape(JsonElement audience)
    {
        if (audience.ValueKind == JsonValueKind.String)
        {
            return true;
        }

        if (audience.ValueKind != JsonValueKind.Array)
        {
            return false;
        }

        // A single valid audience must not hide a malformed entry elsewhere
        // in a signed array. Every value must be a string.
        foreach (var value in audience.EnumerateArray())
        {
            if (value.ValueKind != JsonValueKind.String)
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>
    /// Rejects caller-supplied SD-JWT control members before the issuer
    /// constructs its own disclosure digests and array placeholders.
    /// </summary>
    private const int MAX_CLAIM_VALIDATION_DEPTH = 64;

    private static void ValidateNoUntrustedSdControlMembers(object? value, string claimPath, int depth = 0)
    {
        if (value is null)
        {
            return;
        }

        // Bound runtime graph traversal to the serializer's default JSON depth.
        // Cyclic dictionaries/lists must cause a catchable error, not stack overflow.
        if (depth > MAX_CLAIM_VALIDATION_DEPTH)
        {
            throw new ArgumentException("Claim nesting exceeds the supported JSON depth.", nameof(value));
        }

        // JwtSigner.WriteValue serializes the public Digest model as an
        // array-element disclosure placeholder {"...": digest.Value}.
        // JsonSerializer.SerializeToElement(digest) instead exposes Value and
        // Algorithm properties, so inspecting its JSON shape misses this case.
        if (value is Digest)
        {
            throw new ArgumentException(
                $"The claim at '{claimPath}' contains a caller-supplied Digest; only the issuer may generate disclosure placeholders.",
                nameof(value));
        }

        // Inspect the JSON representation, not only Dictionary<string, object>.
        // Callers can supply anonymous objects, JsonElement, records, dictionaries
        // with different value types, or arrays containing any of those.
        if (value is JsonElement jsonElement)
        {
            ValidateNoUntrustedSdControlMembersElement(jsonElement, claimPath, depth);
            return;
        }

        // A string is IEnumerable<char>, but is a JSON scalar. Skip
        // per-character traversal, allocations and redundant serialization.
        if (value is string or decimal or Guid or DateTime or DateTimeOffset or Uri ||
            value.GetType().IsPrimitive ||
            value.GetType().IsEnum)
        {
            return;
        }

        if (value is JsonNode node)
        {
            using var nodeDoc = JwtSigner.SerializeClaimValueDocument(node);
            ValidateNoUntrustedSdControlMembersElement(nodeDoc.RootElement, claimPath, depth);
            return;
        }

        // Keep common dictionaries and arrays on the no-serialization path.
        // Non-generic IDictionary also covers Dictionary<string, string>.
        if (value is System.Collections.IDictionary dictionary)
        {
            foreach (System.Collections.DictionaryEntry entry in dictionary)
            {
                if (entry.Key is not string propertyName)
                {
                    throw new ArgumentException("JSON claim dictionary keys must be strings.", nameof(value));
                }

                ValidateReservedSdControlName(propertyName, claimPath);
                ValidateNoUntrustedSdControlMembers(entry.Value, $"{claimPath}.{propertyName}", depth + 1);
            }

            return;
        }

        if (value is IReadOnlyDictionary<string, object> readOnlyObjectDict)
        {
            foreach (var kvp in readOnlyObjectDict)
            {
                ValidateReservedSdControlName(kvp.Key, claimPath);
                ValidateNoUntrustedSdControlMembers(kvp.Value, $"{claimPath}.{kvp.Key}", depth + 1);
            }

            return;
        }

        if (value is IReadOnlyDictionary<string, string> readOnlyStringDict)
        {
            foreach (var kvp in readOnlyStringDict)
            {
                ValidateReservedSdControlName(kvp.Key, claimPath);
            }

            return;
        }

        if (value is System.Collections.IList list)
        {
            // Multidimensional arrays implement IList but their single-index
            // indexer throws. Foreach preserves JwtSigner's array traversal.
            var index = 0;
            foreach (var item in list)
            {
                ValidateNoUntrustedSdControlMembers(item, $"{claimPath}[{index}]", depth + 1);
                index++;
            }

            return;
        }

        if (value is System.Collections.IEnumerable enumerable)
        {
            // JwtSigner enumerates runtime values, even when a collection
            // declares its element type as IEnumerable. Inspect those actual
            // values rather than only their declared serializer contracts.
            var index = 0;
            foreach (var item in enumerable)
            {
                ValidateNoUntrustedSdControlMembers(item, $"{claimPath}[{index}]", depth + 1);
                index++;
            }

            return;
        }

        // For arbitrary serializable objects (including anonymous types and
        // immutable dictionaries), inspect via the signer's single serialization
        // path so validated and signed JSON representations always match.
        using var serializedDoc = JwtSigner.SerializeClaimValueDocument(value);
        ValidateNoUntrustedSdControlMembersElement(serializedDoc.RootElement, claimPath, depth);
    }

    private static void ValidateNoUntrustedSdControlMembersElement(JsonElement value, string claimPath, int depth)
    {
        if (depth > MAX_CLAIM_VALIDATION_DEPTH)
        {
            throw new ArgumentException("Claim nesting exceeds the supported JSON depth.", nameof(value));
        }

        if (value.ValueKind == JsonValueKind.Object)
        {
            // JsonElement preserves repeated names, including escaped equivalents.
            // Refuse ambiguous objects before the issuer authenticates their bytes:
            // the verifier already rejects them and consumers may disagree on the
            // first/last value. Check each nested object, including array entries.
            if (JsonObjectMemberGuard.HasInvalidOrDuplicateNames(value))
            {
                throw new ArgumentException(
                    $"The JSON object at '{claimPath}' contains duplicate or invalid member names.",
                    nameof(value));
            }

            foreach (var property in value.EnumerateObject())
            {
                ValidateReservedSdControlName(property.Name, claimPath);
                ValidateNoUntrustedSdControlMembersElement(property.Value, $"{claimPath}.{property.Name}", depth + 1);
            }
        }
        else if (value.ValueKind == JsonValueKind.Array)
        {
            var index = 0;
            foreach (var item in value.EnumerateArray())
            {
                ValidateNoUntrustedSdControlMembersElement(item, $"{claimPath}[{index}]", depth + 1);
                index++;
            }
        }
    }

    private static void ValidateReservedSdControlName(string propertyName, string claimPath)
    {
        if (propertyName is Constants.SD_CLAIM_NAME or "...")
        {
            throw new ArgumentException(
                $"The claim '{propertyName}' at path '{claimPath}.{propertyName}' is reserved for issuer-generated SD-JWT disclosure references.",
                nameof(propertyName));
        }

        if (propertyName == Constants.SD_ALG_CLAIM_NAME)
        {
            throw new ArgumentException(
                $"The claim '{Constants.SD_ALG_CLAIM_NAME}' was found in nested object at path '{claimPath}.{propertyName}'. " +
                "Per SD-JWT specification section 4.2.3, _sd_alg MUST appear at the top level of the SD-JWT payload " +
                "and MUST NOT be used in any object nested within the payload.",
                nameof(propertyName));
        }
    }
}
