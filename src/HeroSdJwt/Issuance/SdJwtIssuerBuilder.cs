using HeroSdJwt.Cryptography;
using HeroSdJwt.Models;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Serialization.Metadata;
using HashAlgorithm = HeroSdJwt.Primitives.HashAlgorithm;
using SignatureAlgorithm = HeroSdJwt.Primitives.SignatureAlgorithm;

namespace HeroSdJwt.Issuance;

/// <summary>
/// Fluent builder for creating SD-JWTs with a clean, easy-to-use API.
/// Provides sensible defaults and a discoverable interface.
/// </summary>
/// <example>
/// <code>
/// // Simple case with HMAC
/// var sdJwt = SdJwtIssuerBuilder.Create()
///     .WithClaims(claims)
///     .MakeSelective("email", "age")
///     .SignWithHmac(key)
///     .Build();
///
/// // With RSA and key binding
/// var sdJwt = SdJwtIssuerBuilder.Create()
///     .WithClaims(claims)
///     .MakeSelective("email", "age")
///     .SignWithRsa(privateKey)
///     .WithKeyBinding(holderPublicKey)
///     .WithDecoys(5)
///     .Build();
/// </code>
/// </example>
public sealed class SdJwtIssuerBuilder : IDisposable
{
    private Dictionary<string, object>? _claims;
    private readonly List<string> _selectiveClaims = [];
    private byte[]? _signingKey;
    private SdJwtSigningKey? _signingKeyHandle;
    private HashAlgorithm _hashAlgorithm = HashAlgorithm.Sha256;
    private SignatureAlgorithm _signatureAlgorithm = SignatureAlgorithm.HS256;
    private byte[]? _holderPublicKey;
    private int _decoyDigestCount = 0;
    private bool _addDefaultExpiration = true;
    private string? _keyId;
    private string? _mediaType;
    private List<string>? _x5cChain;

    // Capture caller-owned collections at configuration time. The issuer signs
    // this exact JSON representation, so a later mutation must not change the
    // credential or leave a nested JsonElement tied to a disposed JsonDocument.
    // Reuse the signer's writer to preserve its dictionary/collection semantics.
    private static object RetainClaimValue(object? value)
    {
        if (value is JsonElement element)
        {
            if (element.ValueKind == JsonValueKind.Undefined)
            {
                throw new ArgumentException("Claim value cannot be an undefined JsonElement.", nameof(value));
            }

            return element.Clone();
        }

        // Every caller-owned reference graph can be mutated after configuration,
        // including POCOs that do not implement IEnumerable. Preserve snapshotting
        // enumerable value types as well. Capture the exact signed representation
        // now, not later when Build() is called.
        if (value is not null && value is not string &&
            (value is System.Collections.IEnumerable || !value.GetType().IsValueType))
        {
            using var snapshot = JwtSigner.SerializeClaimValueDocument(value);
            return snapshot.RootElement.Clone();
        }

        return value!;
    }

    /// <summary>
    /// Creates a new builder instance.
    /// </summary>
    public static SdJwtIssuerBuilder Create()
    {
        return new SdJwtIssuerBuilder();
    }

    /// <summary>
    /// Sets all claims for the SD-JWT.
    /// </summary>
    /// <param name="claims">The claims to include in the JWT.</param>
    public SdJwtIssuerBuilder WithClaims(Dictionary<string, object> claims)
    {
        ArgumentNullException.ThrowIfNull(claims);

        // Own top-level entries and detach JsonElement values from caller-owned documents.
        var ownedClaims = new Dictionary<string, object>(claims.Count, StringComparer.Ordinal);
        foreach (var (name, value) in claims)
        {
            ownedClaims.Add(name, RetainClaimValue(value));
        }

        _claims = ownedClaims;
        return this;
    }

    /// <summary>
    /// Adds a single claim to the SD-JWT.
    /// </summary>
    /// <param name="name">Claim name.</param>
    /// <param name="value">Claim value.</param>
    public SdJwtIssuerBuilder WithClaim(string name, object value)
    {
        _claims ??= [];
        _claims[name] = RetainClaimValue(value);
        return this;
    }

    /// <summary>
    /// Adds a strongly typed claim serialized via a source-generated <see cref="JsonTypeInfo{T}"/>
    /// without reflection, preserving full Native AOT compatibility.
    /// </summary>
    /// <typeparam name="T">The claim value type.</typeparam>
    /// <param name="name">Claim name.</param>
    /// <param name="value">Claim value.</param>
    /// <param name="jsonTypeInfo">Source-generated JSON type metadata for <typeparamref name="T"/>.</param>
    public SdJwtIssuerBuilder WithClaim<T>(string name, T value, JsonTypeInfo<T> jsonTypeInfo)
    {
        ArgumentNullException.ThrowIfNull(name);
        ArgumentNullException.ThrowIfNull(jsonTypeInfo);

        var element = JsonSerializer.SerializeToElement(value, jsonTypeInfo);
        if (Verification.JsonObjectMemberGuard.HasInvalidOrDuplicateNamesRecursively(element))
        {
            throw new ArgumentException(
                "JWT claim value contains duplicate or invalid JSON object member names.",
                nameof(value));
        }

        _claims ??= [];
        _claims[name] = element.Clone();
        return this;
    }

    /// <summary>
    /// Marks claims as selectively disclosable.
    /// Supports dot notation for nested claims (e.g., "address.city") and
    /// array element notation (e.g., "degrees[1]").
    /// </summary>
    /// <param name="claimNames">Names of claims to make selectively disclosable.</param>
    public SdJwtIssuerBuilder MakeSelective(params string[] claimNames)
    {
        _selectiveClaims.AddRange(claimNames);
        return this;
    }

    private void SetRawSigningKey(byte[] key, SignatureAlgorithm algorithm)
    {
        ArgumentNullException.ThrowIfNull(key);
        if (_signingKey is not null)
        {
            CryptographicOperations.ZeroMemory(_signingKey);
        }

        _signingKeyHandle = null;
        _signingKey = (byte[])key.Clone();
        _signatureAlgorithm = algorithm;
    }

    /// <summary>
    /// Zeroes and clears any owned signing key material stored in this builder, and releases
    /// the reference to any configured <see cref="SdJwtSigningKey"/> handle without disposing it.
    /// </summary>
    public void ClearSigningKey()
    {
        if (_signingKey is not null)
        {
            CryptographicOperations.ZeroMemory(_signingKey);
            _signingKey = null;
        }

        _signingKeyHandle = null;
    }

    /// <summary>
    /// Releases and zeroes any owned signing key material held by this builder.
    /// </summary>
    public void Dispose() => ClearSigningKey();

    /// <summary>
    /// Signs the SD-JWT with HMAC-SHA256.
    /// This is the most common and simplest signature algorithm.
    /// </summary>
    /// <param name="key">HMAC key (recommended: 256 bits / 32 bytes).</param>
    public SdJwtIssuerBuilder SignWithHmac(byte[] key)
    {
        // Own the configured key material; caller-owned byte arrays may be cleared or reused.
        SetRawSigningKey(key, SignatureAlgorithm.HS256);
        return this;
    }

    /// <summary>
    /// Signs the SD-JWT with RSA-SHA256.
    /// Requires a private key in PKCS#8 format (minimum 2048 bits).
    /// </summary>
    /// <param name="privateKey">RSA private key in PKCS#8 format.</param>
    public SdJwtIssuerBuilder SignWithRsa(byte[] privateKey)
    {
        SetRawSigningKey(privateKey, SignatureAlgorithm.RS256);
        return this;
    }

    /// <summary>
    /// Signs the SD-JWT with ECDSA P-256 SHA256.
    /// Requires a private key in PKCS#8 format with P-256 curve.
    /// </summary>
    /// <param name="privateKey">ECDSA private key in PKCS#8 format.</param>
    public SdJwtIssuerBuilder SignWithEcdsa(byte[] privateKey)
    {
        SetRawSigningKey(privateKey, SignatureAlgorithm.ES256);
        return this;
    }

    /// <summary>
    /// Signs the SD-JWT with a reusable, pre-validated <see cref="SdJwtSigningKey"/> handle.
    /// The caller retains ownership and disposal responsibility for <paramref name="signingKey"/>.
    /// </summary>
    public SdJwtIssuerBuilder SignWith(SdJwtSigningKey signingKey)
    {
        ArgumentNullException.ThrowIfNull(signingKey);
        signingKey.ThrowIfDisposed();
        if (_signingKey is not null)
        {
            CryptographicOperations.ZeroMemory(_signingKey);
            _signingKey = null;
        }

        _signingKeyHandle = signingKey;
        _signatureAlgorithm = signingKey.Algorithm;
        return this;
    }

    /// <summary>
    /// Signs the SD-JWT with a specified key and <see cref="SignatureAlgorithm"/>.
    /// </summary>
    /// <param name="signingKey">Signing key bytes in the format required by <paramref name="algorithm"/>.</param>
    /// <param name="algorithm">Signature algorithm to use.</param>
    public SdJwtIssuerBuilder SignWith(byte[] signingKey, SignatureAlgorithm algorithm)
    {
        ArgumentNullException.ThrowIfNull(signingKey);
        if (!Enum.IsDefined(typeof(SignatureAlgorithm), algorithm))
        {
            throw new ArgumentException($"Unsupported algorithm: {algorithm}", nameof(algorithm));
        }

        SetRawSigningKey(signingKey, algorithm);
        return this;
    }

    /// <summary>
    /// Signs the SD-JWT with HMAC-SHA384.
    /// </summary>
    /// <param name="key">HMAC key (minimum 384 bits / 48 bytes per RFC 7518 Section 3.2).</param>
    public SdJwtIssuerBuilder SignWithHmacSha384(byte[] key)
    {
        SetRawSigningKey(key, SignatureAlgorithm.HS384);
        return this;
    }

    /// <summary>
    /// Signs the SD-JWT with HMAC-SHA512.
    /// </summary>
    /// <param name="key">HMAC key (minimum 512 bits / 64 bytes per RFC 7518 Section 3.2).</param>
    public SdJwtIssuerBuilder SignWithHmacSha512(byte[] key)
    {
        SetRawSigningKey(key, SignatureAlgorithm.HS512);
        return this;
    }

    /// <summary>
    /// Signs the SD-JWT with RSASSA-PSS using SHA-256 (PS256).
    /// Requires a private key in PKCS#8 format (minimum 2048 bits).
    /// </summary>
    /// <param name="privateKey">RSA private key in PKCS#8 format.</param>
    public SdJwtIssuerBuilder SignWithRsaPss(byte[] privateKey)
    {
        SetRawSigningKey(privateKey, SignatureAlgorithm.PS256);
        return this;
    }

    /// <summary>
    /// Signs the SD-JWT with ECDSA P-384 SHA-384 (ES384).
    /// Requires a private key in PKCS#8 format with P-384 curve.
    /// </summary>
    /// <param name="privateKey">ECDSA P-384 private key in PKCS#8 format.</param>
    public SdJwtIssuerBuilder SignWithEcdsaP384(byte[] privateKey)
    {
        SetRawSigningKey(privateKey, SignatureAlgorithm.ES384);
        return this;
    }

    /// <summary>
    /// Signs the SD-JWT with ECDSA P-521 SHA-512 (ES512).
    /// Requires a private key in PKCS#8 format with P-521 curve.
    /// </summary>
    /// <param name="privateKey">ECDSA P-521 private key in PKCS#8 format.</param>
    public SdJwtIssuerBuilder SignWithEcdsaP521(byte[] privateKey)
    {
        SetRawSigningKey(privateKey, SignatureAlgorithm.ES512);
        return this;
    }

    /// <summary>
    /// Signs the SD-JWT with EdDSA using Ed25519. Accepts a 32-byte RFC 8032 raw seed
    /// or RFC 8410 PKCS#8 Ed25519 PrivateKeyInfo version 0 (a 64-byte seed-prefixed key
    /// is also accepted by the underlying cryptographic backend).
    /// </summary>
    /// <param name="privateKey">Ed25519 32-byte seed or RFC 8410 PKCS#8 key.</param>
    public SdJwtIssuerBuilder SignWithEd25519(byte[] privateKey)
    {
        SetRawSigningKey(privateKey, SignatureAlgorithm.EdDSA);
        return this;
    }

    /// <summary>
    /// Signs the SD-JWT with ML-DSA-65 (NIST FIPS 204). Requires .NET 10 or later with OS PQC support.
    /// </summary>
    /// <param name="privateKey">ML-DSA-65 private key in PKCS#8 DER format.</param>
    /// <exception cref="NotSupportedException">Thrown on target frameworks prior to .NET 10.</exception>
    public SdJwtIssuerBuilder SignWithMlDsa65(byte[] privateKey)
    {
        ArgumentNullException.ThrowIfNull(privateKey);
#if NET10_0_OR_GREATER
        SetRawSigningKey(privateKey, SignatureAlgorithm.MLDSA65);
        return this;
#else
        throw new NotSupportedException("ML-DSA-65 signing requires .NET 10 or later.");
#endif
    }

    /// <summary>
    /// Signs the SD-JWT with ML-DSA-87 (NIST FIPS 204). Requires .NET 10 or later with OS PQC support.
    /// </summary>
    /// <param name="privateKey">ML-DSA-87 private key in PKCS#8 DER format.</param>
    /// <exception cref="NotSupportedException">Thrown on target frameworks prior to .NET 10.</exception>
    public SdJwtIssuerBuilder SignWithMlDsa87(byte[] privateKey)
    {
        ArgumentNullException.ThrowIfNull(privateKey);
#if NET10_0_OR_GREATER
        SetRawSigningKey(privateKey, SignatureAlgorithm.MLDSA87);
        return this;
#else
        throw new NotSupportedException("ML-DSA-87 signing requires .NET 10 or later.");
#endif
    }

    /// <summary>
    /// Sets the hash algorithm for disclosure digests.
    /// Default is SHA-256, which is recommended by the SD-JWT specification.
    /// </summary>
    /// <param name="algorithm">Hash algorithm to use.</param>
    public SdJwtIssuerBuilder WithHashAlgorithm(HashAlgorithm algorithm)
    {
        if (algorithm is not (HashAlgorithm.Sha256 or HashAlgorithm.Sha384 or HashAlgorithm.Sha512))
        {
            throw new ArgumentOutOfRangeException(nameof(algorithm), algorithm, "Hash algorithm must be Sha256, Sha384, or Sha512.");
        }

        _hashAlgorithm = algorithm;
        return this;
    }

    /// <summary>
    /// Adds key binding (holder binding) to the SD-JWT.
    /// The holder's public key will be embedded in the JWT's cnf claim,
    /// allowing the holder to prove possession during presentation.
    /// </summary>
    /// <param name="holderPublicKey">Holder's public key in SubjectPublicKeyInfo format.</param>
    public SdJwtIssuerBuilder WithKeyBinding(byte[] holderPublicKey)
    {
        _holderPublicKey = (byte[])(holderPublicKey ?? throw new ArgumentNullException(nameof(holderPublicKey))).Clone();
        return this;
    }

    /// <summary>
    /// Adds decoy digests for privacy enhancement.
    /// Decoy digests prevent enumeration of the number of selectively disclosable claims.
    /// Per SD-JWT spec section 4.2.5.
    /// </summary>
    /// <param name="count">Number of decoy digests to add (0-50 recommended; constrained by the JWT size limit).</param>
    public SdJwtIssuerBuilder WithDecoys(int count)
    {
        if (count < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(count), "Decoy count cannot be negative");
        }

        ArgumentOutOfRangeException.ThrowIfGreaterThan(count, DecoyDigestGenerator.MAXIMUM_DECOY_DIGESTS, nameof(count));

        _decoyDigestCount = count;
        return this;
    }

    /// <summary>
    /// Sets the key identifier (kid) to include in the JWT header.
    /// Enables key rotation by identifying which key was used to sign the JWT.
    /// Per RFC 7515 Section 4.1.4.
    /// </summary>
    /// <param name="keyId">The key identifier string (1-256 printable ASCII characters).</param>
    /// <returns>The builder instance for method chaining.</returns>
    /// <exception cref="ArgumentException">Thrown when keyId is empty, exceeds 256 characters, or contains non-printable characters.</exception>
    public SdJwtIssuerBuilder WithKeyId(string keyId)
    {
        Primitives.KeyIdValidator.Validate(keyId);
        _keyId = keyId;
        return this;
    }

    /// <summary>
    /// Omits the issuer's implicit five-minute expiration when no exp claim is
    /// supplied. Only use when a trusted application policy enforces lifetime
    /// separately. An explicitly supplied exp remains unchanged and validated.
    /// </summary>
    /// <returns>This builder for method chaining.</returns>
    public SdJwtIssuerBuilder WithoutImplicitExpiration()
    {
        _addDefaultExpiration = false;
        return this;
    }

    /// <summary>
    /// Sets the JOSE <c>typ</c> header parameter (for example <c>"dc+sd-jwt"</c> or <c>"statuslist+jwt"</c>).
    /// Defaults to <c>"JWT"</c> when not specified.
    /// </summary>
    /// <param name="mediaType">The media type string (1-128 printable non-whitespace ASCII characters).</param>
    /// <returns>This builder for method chaining.</returns>
    public SdJwtIssuerBuilder WithMediaType(string mediaType)
    {
        JwtSigner.ValidateMediaType(mediaType);
        _mediaType = mediaType;
        return this;
    }

    /// <summary>
    /// Configures the SD-JWT VC verifiable credential type (<c>vct</c>) claim and optional
    /// <c>vct#integrity</c> Subresource Integrity digest. Sets the JOSE <c>typ</c> header to
    /// <c>"dc+sd-jwt"</c> if no media type has been explicitly configured.
    /// </summary>
    /// <param name="vct">The non-empty verifiable credential type identifier or URI.</param>
    /// <param name="integrity">Optional SRI integrity metadata (<c>sha256-...</c>, <c>sha384-...</c>, or <c>sha512-...</c>).</param>
    /// <returns>This builder for method chaining.</returns>
    public SdJwtIssuerBuilder WithVerifiableCredentialType(string vct, string? integrity = null)
    {
        if (string.IsNullOrWhiteSpace(vct))
        {
            throw new ArgumentException("Verifiable credential type ('vct') cannot be null or whitespace.", nameof(vct));
        }

        if (integrity is not null)
        {
            VerifiableCredentials.SdJwtVcIntegrity.ValidateFormat(integrity, nameof(integrity));
        }

        _claims ??= [with(StringComparer.Ordinal)];
        _claims[VerifiableCredentials.SdJwtVcConstants.VCT_CLAIM_NAME] = vct;
        if (integrity is not null)
        {
            _claims[VerifiableCredentials.SdJwtVcConstants.VCT_INTEGRITY_CLAIM_NAME] = integrity;
        }

        _mediaType ??= VerifiableCredentials.SdJwtVcConstants.DEFAULT_MEDIA_TYPE;
        return this;
    }

    /// <summary>
    /// Adds a Token Status List reference under the top-level <c>status.status_list</c> claim
    /// per <c>draft-ietf-oauth-status-list</c>.
    /// </summary>
    /// <param name="statusListUri">Absolute HTTP or HTTPS URI of the status list token.</param>
    /// <param name="index">Non-negative index within the status list bitstring.</param>
    /// <returns>This builder for method chaining.</returns>
    public SdJwtIssuerBuilder WithStatusListReference(string statusListUri, int index)
    {
        if (string.IsNullOrWhiteSpace(statusListUri) ||
            !Uri.TryCreate(statusListUri, UriKind.Absolute, out var parsedUri) ||
            (!string.Equals(parsedUri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase) &&
             !string.Equals(parsedUri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase)))
        {
            throw new ArgumentException("Status list URI must be an absolute HTTP or HTTPS URI.", nameof(statusListUri));
        }

        ArgumentOutOfRangeException.ThrowIfNegative(index, nameof(index));

        _claims ??= [with(StringComparer.Ordinal)];
        if (_claims.ContainsKey(VerifiableCredentials.SdJwtVcConstants.STATUS_CLAIM_NAME))
        {
            throw new InvalidOperationException("The 'status' claim has already been set.");
        }

        _claims[VerifiableCredentials.SdJwtVcConstants.STATUS_CLAIM_NAME] = new Dictionary<string, object>(StringComparer.Ordinal)
        {
            [VerifiableCredentials.SdJwtVcConstants.STATUS_LIST_CLAIM_NAME] = new Dictionary<string, object>(StringComparer.Ordinal)
            {
                [VerifiableCredentials.SdJwtVcConstants.STATUS_LIST_URI_PROPERTY] = statusListUri,
                [VerifiableCredentials.SdJwtVcConstants.STATUS_LIST_INDEX_PROPERTY] = index
            }
        };

        return this;
    }

    /// <summary>
    /// Includes an X.509 certificate chain (<c>x5c</c>) in the JOSE protected header per RFC 7515 §4.1.6.
    /// The leaf (signing) certificate must appear first.
    /// </summary>
    /// <param name="certificates">Ordered chain of 1 to 10 X.509 certificates (leaf first).</param>
    /// <returns>This builder for method chaining.</returns>
    public SdJwtIssuerBuilder WithX509CertificateChain(IEnumerable<X509Certificate2> certificates)
    {
        ArgumentNullException.ThrowIfNull(certificates);

        var encoded = new List<string>();
        foreach (var cert in certificates)
        {
            if (cert is null)
            {
                throw new ArgumentException("X.509 certificate chain cannot contain null entries.", nameof(certificates));
            }

            if (encoded.Count >= 10)
            {
                throw new ArgumentException("X.509 certificate chain cannot exceed 10 certificates.", nameof(certificates));
            }

            encoded.Add(Convert.ToBase64String(cert.RawData));
        }

        if (encoded.Count == 0)
        {
            throw new ArgumentException("X.509 certificate chain cannot be empty.", nameof(certificates));
        }

        _x5cChain = encoded;
        return this;
    }

    /// <summary>
    /// Includes a DER-encoded X.509 certificate chain (<c>x5c</c>) in the JOSE protected header per RFC 7515 §4.1.6.
    /// The leaf (signing) certificate must appear first.
    /// </summary>
    /// <param name="derCertificates">Ordered chain of 1 to 10 DER-encoded certificates (leaf first).</param>
    /// <returns>This builder for method chaining.</returns>
    public SdJwtIssuerBuilder WithX509CertificateChain(IEnumerable<byte[]> derCertificates)
    {
        ArgumentNullException.ThrowIfNull(derCertificates);

        var encoded = new List<string>();
        foreach (var der in derCertificates)
        {
            if (der is null || der.Length == 0)
            {
                throw new ArgumentException("X.509 certificate chain cannot contain null or empty DER buffers.", nameof(derCertificates));
            }

            if (encoded.Count >= 10)
            {
                throw new ArgumentException("X.509 certificate chain cannot exceed 10 certificates.", nameof(derCertificates));
            }

            encoded.Add(Convert.ToBase64String(der));
        }

        if (encoded.Count == 0)
        {
            throw new ArgumentException("X.509 certificate chain cannot be empty.", nameof(derCertificates));
        }

        _x5cChain = encoded;
        return this;
    }

    /// <summary>
    /// Builds the SD-JWT with the configured options.
    /// </summary>
    /// <returns>The created SD-JWT.</returns>
    /// <exception cref="InvalidOperationException">Thrown when required properties are not set.</exception>
    public SdJwt Build()
    {
        if (_claims == null)
        {
            throw new InvalidOperationException("Claims must be set. Call WithClaims() or WithClaim().");
        }

        if (_signingKey == null && _signingKeyHandle == null)
        {
            throw new InvalidOperationException("Signing key must be set. Call SignWith(), SignWithHmac(), SignWithRsa(), SignWithEcdsa(), or SignWithEd25519().");
        }

        if (_mediaType is not null && VerifiableCredentials.SdJwtVcConstants.IsVcMediaType(_mediaType))
        {
            foreach (var claimPath in _selectiveClaims)
            {
                if (string.Equals(claimPath, VerifiableCredentials.SdJwtVcConstants.VCT_CLAIM_NAME, StringComparison.Ordinal) ||
                    string.Equals(claimPath, VerifiableCredentials.SdJwtVcConstants.VCT_INTEGRITY_CLAIM_NAME, StringComparison.Ordinal) ||
                    string.Equals(claimPath, VerifiableCredentials.SdJwtVcConstants.STATUS_CLAIM_NAME, StringComparison.Ordinal) ||
                    claimPath.StartsWith("status.", StringComparison.Ordinal) ||
                    claimPath.StartsWith("status[", StringComparison.Ordinal))
                {
                    throw new InvalidOperationException(
                        $"Claim '{claimPath}' must not be selectively disclosable in an SD-JWT VC.");
                }
            }
        }

        var issuer = new SdJwtIssuer(
            new DisclosureGenerator(),
            new DigestCalculator(),
            new EcPublicKeyConverter(),
            new JwtSigner());
        return _signingKeyHandle is not null
            ? issuer.CreateSdJwt(
                _claims,
                _selectiveClaims,
                _signingKeyHandle,
                _hashAlgorithm,
                _holderPublicKey,
                _decoyDigestCount,
                _keyId,
                _addDefaultExpiration,
                _mediaType,
                _x5cChain)
            : issuer.CreateSdJwt(
                _claims,
                _selectiveClaims,
                _signingKey!,
                _hashAlgorithm,
                _signatureAlgorithm,
                _holderPublicKey,
                _decoyDigestCount,
                _keyId,
                _addDefaultExpiration,
                _mediaType,
                _x5cChain);
    }
}
