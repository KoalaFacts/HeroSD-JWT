using HeroSdJwt.Diagnostics;
using HeroSdJwt.Exceptions;
using HeroSdJwt.Primitives;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using ErrorCode = HeroSdJwt.Primitives.ErrorCode;

namespace HeroSdJwt.VerifiableCredentials;

/// <summary>
/// Validates JOSE <c>x5c</c> X.509 certificate chains per RFC 7515 §4.1.6 and
/// <c>draft-ietf-oauth-sd-jwt-vc</c> §3.5 with explicit root pinning, key-usage/basic-constraint
/// checks, self-signed leaf rejection, and issuer SAN binding.
/// </summary>
public static class X5cCertificateValidator
{
    private const string BASIC_CONSTRAINTS_OID = "2.5.29.19";
    private const string KEY_USAGE_OID = "2.5.29.15";

    /// <summary>
    /// Validates a JOSE <c>x5c</c> chain of standard Base64-encoded DER certificates and returns
    /// the validated leaf public key pinned to <paramref name="joseAlgorithm"/>.
    /// </summary>
    public static X5cValidationResult ValidateChain(
        IReadOnlyList<string> x5cBase64Chain,
        SignatureAlgorithm joseAlgorithm,
        string? expectedIssuer,
        X5cValidationOptions options)
    {
        try
        {
            var result = ValidateChainCore(x5cBase64Chain, joseAlgorithm, expectedIssuer, options);
            SdJwtTelemetry.RecordX5cValidation(isValid: true);
            return result;
        }
        catch
        {
            SdJwtTelemetry.RecordX5cValidation(isValid: false);
            throw;
        }
    }

    private static X5cValidationResult ValidateChainCore(
        IReadOnlyList<string> x5cBase64Chain,
        SignatureAlgorithm joseAlgorithm,
        string? expectedIssuer,
        X5cValidationOptions options)
    {
        ArgumentNullException.ThrowIfNull(x5cBase64Chain);
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();

        if (x5cBase64Chain.Count == 0 || x5cBase64Chain.Count > options.MaxChainLength)
        {
            throw new SdJwtException(
                $"JOSE 'x5c' chain must contain between 1 and {options.MaxChainLength} certificates.",
                ErrorCode.InvalidInput);
        }

        var loadedCertificates = new List<X509Certificate2>(x5cBase64Chain.Count);
        byte[]? leafDer = null;
        try
        {
            for (var i = 0; i < x5cBase64Chain.Count; i++)
            {
                var der = DecodeStrictStandardBase64(x5cBase64Chain[i], options.MaxCertificateBytes, i);
                if (i == 0)
                {
                    leafDer = der;
                }

                try
                {
                    loadedCertificates.Add(X509DerHelper.LoadCertificate(der));
                }
                catch (CryptographicException ex)
                {
                    throw new SdJwtException($"Certificate at x5c[{i}] is not valid DER X.509.", ErrorCode.InvalidInput, ex);
                }
            }

            var leaf = loadedCertificates[0];

            // Reject CA certificates as signing leaves (BasicConstraints CA=true).
            foreach (var ext in leaf.Extensions)
            {
                if (string.Equals(ext.Oid?.Value, BASIC_CONSTRAINTS_OID, StringComparison.Ordinal) &&
                    ext is X509BasicConstraintsExtension bc &&
                    bc.CertificateAuthority)
                {
                    throw new SdJwtException(
                        "Leaf certificate in 'x5c' must not be a Certificate Authority (CA=true).",
                        ErrorCode.InvalidInput);
                }

                if (string.Equals(ext.Oid?.Value, KEY_USAGE_OID, StringComparison.Ordinal) &&
                    ext is X509KeyUsageExtension ku &&
                    (ku.KeyUsages & X509KeyUsageFlags.DigitalSignature) == 0)
                {
                    throw new SdJwtException(
                        "Leaf certificate KeyUsage extension must permit DigitalSignature.",
                        ErrorCode.InvalidInput);
                }
            }

            // Reject self-signed leaf certificates by default.
            if (options.RejectSelfSignedLeaf &&
                leaf.SubjectName.RawData.AsSpan().SequenceEqual(leaf.IssuerName.RawData))
            {
                throw new SdJwtException(
                    "Self-signed leaf certificates are not permitted in 'x5c'.",
                    ErrorCode.InvalidInput);
            }

            // Build and verify X.509 chain.
            using var chain = new X509Chain();
            chain.ChainPolicy.RevocationMode = options.RevocationMode;
            chain.ChainPolicy.RevocationFlag = X509RevocationFlag.ExcludeRoot;
            chain.ChainPolicy.VerificationTime = (options.ReferenceTimeUtc ?? DateTimeOffset.UtcNow).UtcDateTime;

            for (var i = 1; i < loadedCertificates.Count; i++)
            {
                _ = chain.ChainPolicy.ExtraStore.Add(loadedCertificates[i]);
            }

            if (options.TrustedRootCertificates is { Count: > 0 } && !options.AllowSystemTrustStore)
            {
#if NETSTANDARD
                foreach (var root in options.TrustedRootCertificates)
                {
                    _ = chain.ChainPolicy.ExtraStore.Add(root);
                }

                // On netstandard2.0/2.1, CustomRootTrust does not exist; allow UntrustedRoot during build
                // and strictly verify the terminal root matches an explicit trusted anchor below.
                chain.ChainPolicy.VerificationFlags = X509VerificationFlags.AllowUnknownCertificateAuthority;
#else
                chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
                foreach (var root in options.TrustedRootCertificates)
                {
                    _ = chain.ChainPolicy.CustomTrustStore.Add(root);
                }

                chain.ChainPolicy.VerificationFlags = X509VerificationFlags.NoFlag;
#endif
            }
            else if (options.TrustedRootCertificates is { Count: > 0 })
            {
                foreach (var root in options.TrustedRootCertificates)
                {
                    _ = chain.ChainPolicy.ExtraStore.Add(root);
                }

                chain.ChainPolicy.VerificationFlags = X509VerificationFlags.NoFlag;
            }

            var built = chain.Build(leaf);
            ValidateChainResult(chain, built, options);

            // Extract and validate Subject Alternative Names (SAN).
            IReadOnlyList<string> dnsNames;
            IReadOnlyList<string> uriNames;
            try
            {
                (dnsNames, uriNames) = X509DerHelper.ExtractSubjectAlternativeNames(leaf);
            }
            catch (ArgumentException ex)
            {
                throw new SdJwtException(ex.Message, ErrorCode.InvalidInput, ex);
            }

            if (options.RequireIssuerSanMatch && expectedIssuer is not null)
            {
                if (!MatchesIssuerSan(expectedIssuer, uriNames, dnsNames, options.AllowWildcardDnsSan))
                {
                    throw new SdJwtException(
                        $"Leaf certificate Subject Alternative Names do not match issuer '{expectedIssuer}'.",
                        ErrorCode.InvalidInput);
                }
            }

            // Extract SPKI and construct algorithm-pinned SdJwtVerificationKey.
            Cryptography.SdJwtVerificationKey verificationKey;
            try
            {
                var spkiDer = X509DerHelper.ExtractSubjectPublicKeyInfo(leafDer);
                verificationKey = X509DerHelper.CreateVerificationKey(spkiDer, joseAlgorithm);
            }
            catch (Exception ex) when (ex is ArgumentException or CryptographicException or NotSupportedException)
            {
                throw new SdJwtException(
                    $"Leaf certificate public key is incompatible with JOSE algorithm '{joseAlgorithm}'.",
                    ErrorCode.InvalidInput,
                    ex);
            }

            return new X5cValidationResult(
                verificationKey,
                leaf.Subject,
                leaf.Thumbprint,
                dnsNames,
                uriNames);
        }
        finally
        {
            foreach (var cert in loadedCertificates)
            {
                cert.Dispose();
            }
        }
    }

    private static void ValidateChainResult(X509Chain chain, bool built, X5cValidationOptions options)
    {
        if (chain.ChainElements.Count == 0)
        {
            throw new SdJwtException("X.509 certificate chain could not be built.", ErrorCode.InvalidInput);
        }

#if NETSTANDARD
        if (options.TrustedRootCertificates is { Count: > 0 } && !options.AllowSystemTrustStore)
        {
            // Every status flag other than UntrustedRoot must fail closed.
            foreach (var status in chain.ChainStatus)
            {
                if (status.Status != X509ChainStatusFlags.NoError &&
                    status.Status != X509ChainStatusFlags.UntrustedRoot)
                {
                    throw new SdJwtException(
                        $"X.509 certificate chain validation failed: {status.Status}.",
                        ErrorCode.InvalidInput);
                }
            }

            var terminalRaw = chain.ChainElements[^1].Certificate.RawData;
            var trustedMatch = false;
            foreach (var root in options.TrustedRootCertificates)
            {
                if (root.RawData.Length == terminalRaw.Length &&
                    CryptographicOperations.FixedTimeEquals(root.RawData, terminalRaw))
                {
                    trustedMatch = true;
                    break;
                }
            }

            if (!trustedMatch)
            {
                throw new SdJwtException(
                    "X.509 certificate chain does not terminate at a trusted root certificate.",
                    ErrorCode.InvalidInput);
            }

            return;
        }
#else
        _ = options;
#endif
        if (!built)
        {
            var firstStatus = chain.ChainStatus.Length > 0
                ? chain.ChainStatus[0].Status.ToString()
                : "Unknown";
            throw new SdJwtException(
                $"X.509 certificate chain validation failed: {firstStatus}.",
                ErrorCode.InvalidInput);
        }
    }

    private static bool MatchesIssuerSan(
        string expectedIssuer,
        IReadOnlyList<string> uriNames,
        IReadOnlyList<string> dnsNames,
        bool allowWildcardDns)
    {
        var hasIssuerUri = Uri.TryCreate(expectedIssuer, UriKind.Absolute, out var issuerUri);

        // Exact ordinal URI SAN match, plus RFC 3986 empty-path '/' normalization (per draft-ietf-oauth-sd-jwt-vc §3.5).
        foreach (var uriSan in uriNames)
        {
            if (string.Equals(uriSan, expectedIssuer, StringComparison.Ordinal))
            {
                return true;
            }

            if (hasIssuerUri &&
                issuerUri is not null &&
                Uri.TryCreate(uriSan, UriKind.Absolute, out var sanParsedUri) &&
                string.Equals(sanParsedUri.AbsoluteUri, issuerUri.AbsoluteUri, StringComparison.Ordinal))
            {
                return true;
            }
        }

        // DNS SAN match against the issuer URI host (or raw hostname).
        var issuerHost = hasIssuerUri && issuerUri is not null
            ? issuerUri.DnsSafeHost
            : expectedIssuer;

        if (string.IsNullOrEmpty(issuerHost))
        {
            return false;
        }

        foreach (var dnsSan in dnsNames)
        {
            if (string.Equals(dnsSan, issuerHost, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            if (allowWildcardDns &&
                dnsSan.StartsWith("*.", StringComparison.Ordinal) &&
                MatchesSingleLabelWildcard(dnsSan, issuerHost))
            {
                return true;
            }
        }

        return false;
    }

    private static bool MatchesSingleLabelWildcard(string wildcardPattern, string host)
    {
        // Require at least two domain labels after "*." (e.g., "*.example.com", never "*.com").
        var suffix = wildcardPattern.AsSpan(1); // includes leading '.'
        if (suffix.Length < 4 || suffix[1..].IndexOf('.') < 0)
        {
            return false;
        }

        if (host.Length <= suffix.Length || !host.AsSpan().EndsWith(suffix, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var label = host.AsSpan(0, host.Length - suffix.Length);
        return label.Length > 0 && label.IndexOf('.') < 0;
    }

    private static byte[] DecodeStrictStandardBase64(string base64, int maxBytes, int index)
    {
        if (string.IsNullOrEmpty(base64))
        {
            throw new SdJwtException($"Certificate entry x5c[{index}] cannot be empty.", ErrorCode.InvalidInput);
        }

        var estimatedBytes = ((long)base64.Length * 3) / 4;
        if (estimatedBytes > maxBytes + 2)
        {
            throw new SdJwtException(
                $"Certificate entry x5c[{index}] exceeds MaxCertificateBytes ({maxBytes}).",
                ErrorCode.InvalidInput);
        }

        foreach (var ch in base64)
        {
            var isValid = ch is (>= 'A' and <= 'Z') or (>= 'a' and <= 'z') or (>= '0' and <= '9') or '+' or '/' or '=';
            if (!isValid)
            {
                throw new SdJwtException(
                    $"Certificate entry x5c[{index}] is not strict standard Base64.",
                    ErrorCode.InvalidInput);
            }
        }

        byte[] decoded;
        try
        {
            decoded = Convert.FromBase64String(base64);
        }
        catch (FormatException ex)
        {
            throw new SdJwtException(
                $"Certificate entry x5c[{index}] is not valid standard Base64.",
                ErrorCode.InvalidInput,
                ex);
        }

        if (decoded.Length == 0 || decoded.Length > maxBytes)
        {
            throw new SdJwtException(
                $"Certificate entry x5c[{index}] decoded size ({decoded.Length}) exceeds MaxCertificateBytes ({maxBytes}).",
                ErrorCode.InvalidInput);
        }

        return decoded;
    }
}
