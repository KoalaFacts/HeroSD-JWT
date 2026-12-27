using HeroSdJwt.Encoding;
using HeroSdJwt.Exceptions;
using HeroSdJwt.Issuance;
using HeroSdJwt.Models;
using System.Security.Cryptography;
using HashAlgorithm = HeroSdJwt.Primitives.HashAlgorithm;

namespace HeroSdJwt.Verification;

/// <summary>
/// Validates disclosure digests using constant-time comparison to prevent timing attacks.
/// </summary>
/// <remarks>
/// Initializes a new instance of the <see cref="DigestValidator"/> class with a digest calculator.
/// </remarks>
/// <param name="digestCalculator">The digest calculator to use.</param>
public class DigestValidator(IDigestCalculator digestCalculator) : IDigestValidator
{
    private readonly IDigestCalculator _digestCalculator = digestCalculator ?? throw new ArgumentNullException(nameof(digestCalculator));

    private bool IsBuiltInCalculator => _digestCalculator.GetType() == typeof(DigestCalculator);

    /// <summary>
    /// Initializes a new instance of the <see cref="DigestValidator"/> class.
    /// </summary>
    public DigestValidator()
        : this(new DigestCalculator())
    {
    }

    /// <summary>
    /// Validates that a disclosure's computed digest matches the expected digest.
    /// Uses constant-time comparison via CryptographicOperations.FixedTimeEquals to prevent timing attacks.
    /// </summary>
    /// <param name="disclosure">The base64url-encoded disclosure to validate.</param>
    /// <param name="expectedDigest">The expected digest from the JWT payload.</param>
    /// <param name="algorithm">The hash algorithm to use for digest computation.</param>
    /// <returns>True if the computed digest matches the expected digest; otherwise, false.</returns>
    /// <exception cref="ArgumentNullException">Thrown when disclosure or expectedDigest is null.</exception>
    public bool ValidateDigest(string disclosure, Digest expectedDigest, HashAlgorithm algorithm)
    {
        ArgumentNullException.ThrowIfNull(disclosure);

        if (IsBuiltInCalculator)
        {
            Span<byte> computedHash = stackalloc byte[64];
            var hashLength = DigestCalculator.ComputeHashBytes(disclosure, algorithm, computedHash);
            return DigestMatchesHash(computedHash[..hashLength], expectedDigest, algorithm);
        }

        // Compute the digest for the given disclosure
        var computedDigestValue = _digestCalculator.ComputeDigest(disclosure, algorithm);
        var computedDigest = new Digest(computedDigestValue, algorithm);

        // Use constant-time comparison from Digest.Equals (which uses CryptographicOperations.FixedTimeEquals)
        return computedDigest.Equals(expectedDigest);
    }

    /// <summary>
    /// Validates all disclosures in a presentation against the digests in the JWT payload.
    /// </summary>
    /// <param name="disclosures">The list of base64url-encoded disclosures.</param>
    /// <param name="expectedDigests">The list of expected digests from the JWT payload.</param>
    /// <param name="algorithm">The hash algorithm to use.</param>
    /// <returns>True if all disclosures have matching digests; otherwise, false.</returns>
    public bool ValidateAllDigests(
        IReadOnlyList<string> disclosures,
        IReadOnlyList<Digest> expectedDigests,
        HashAlgorithm algorithm)
    {
        ArgumentNullException.ThrowIfNull(disclosures);
        ArgumentNullException.ThrowIfNull(expectedDigests);

        // RFC 9901 Section 7.1 forbids repeated digest references, even
        // when the duplicated digest is a decoy with no matching Disclosure.
        // Digest equality also recognizes equivalent padded base64url aliases.
        // Reuse the uniqueness set for membership checks on larger inputs.
        HashSet<Digest>? expectedLookup = null;
        if (expectedDigests.Count >= 8)
        {
            expectedLookup = [];
            for (var i = 0; i < expectedDigests.Count; i++)
            {
                if (!expectedLookup.Add(expectedDigests[i]))
                {
                    return false;
                }
            }
        }
        else
        {
            // Preserve the allocation-free common case with only a few digests.
            for (var i = 1; i < expectedDigests.Count; i++)
            {
                for (var j = 0; j < i; j++)
                {
                    if (expectedDigests[i].Equals(expectedDigests[j]))
                    {
                        return false;
                    }
                }
            }
        }

        // RFC 9901 forbids repeating the same Disclosure. Enforce this also
        // for callers using the digest validator directly, rather than only
        // when the full presentation verifier is used.
        var useDisclosureSet = disclosures.Count >= 8;
        HashSet<string>? seenDisclosures = null;
        var useZeroAllocHash = IsBuiltInCalculator && expectedLookup is null;
        Span<byte> computedHash = stackalloc byte[64];

        for (var i = 0; i < disclosures.Count; i++)
        {
            var disclosure = disclosures[i];
            if (i > 0)
            {
                if (useDisclosureSet)
                {
                    seenDisclosures ??= new HashSet<string>([disclosures[0]], StringComparer.Ordinal);
                    if (!seenDisclosures.Add(disclosure))
                    {
                        return false;
                    }
                }
                else
                {
                    for (var j = 0; j < i; j++)
                    {
                        if (string.Equals(disclosure, disclosures[j], StringComparison.Ordinal))
                        {
                            return false;
                        }
                    }
                }
            }

            if (useZeroAllocHash)
            {
                var hashLength = DigestCalculator.ComputeHashBytes(disclosure, algorithm, computedHash);
                var hashSlice = computedHash[..hashLength];
                var found = false;
                // Use indexed access instead of foreach over IReadOnlyList<Digest> to avoid boxing the enumerator.
                for (var k = 0; k < expectedDigests.Count; k++)
                {
                    if (DigestMatchesHash(hashSlice, expectedDigests[k], algorithm))
                    {
                        found = true;
                        break;
                    }
                }

                if (!found)
                {
                    return false;
                }

                continue;
            }

            // Validate each digest immediately. No need to retain a second
            // list of computed hashes for the duration of verification.
            var computedDigest = new Digest(
                _digestCalculator.ComputeDigest(disclosure, algorithm),
                algorithm);

            if (expectedLookup is not null)
            {
                if (!expectedLookup.Contains(computedDigest))
                {
                    return false;
                }

                continue;
            }

            var matched = false;
            for (var k = 0; k < expectedDigests.Count; k++)
            {
                if (computedDigest.Equals(expectedDigests[k]))
                {
                    matched = true;
                    break;
                }
            }

            if (!matched)
            {
                return false;
            }
        }

        return true;
    }

    internal bool ContainsAnyMatchingDigest(
        IReadOnlyList<string> disclosures,
        IReadOnlyList<Digest> targetDigests,
        HashAlgorithm algorithm)
    {
        if (disclosures.Count == 0 || targetDigests.Count == 0)
        {
            return false;
        }

        HashSet<Digest>? lookup = null;
        if (targetDigests.Count >= 8)
        {
            lookup = [.. targetDigests];
        }

        var useZeroAllocHash = IsBuiltInCalculator && lookup is null;
        Span<byte> computedHash = stackalloc byte[64];

        for (var i = 0; i < disclosures.Count; i++)
        {
            var disclosure = disclosures[i];
            if (useZeroAllocHash)
            {
                var hashLength = DigestCalculator.ComputeHashBytes(disclosure, algorithm, computedHash);
                var hashSlice = computedHash[..hashLength];
                for (var k = 0; k < targetDigests.Count; k++)
                {
                    if (DigestMatchesHash(hashSlice, targetDigests[k], algorithm))
                    {
                        return true;
                    }
                }

                continue;
            }

            var computedDigest = new Digest(
                _digestCalculator.ComputeDigest(disclosure, algorithm),
                algorithm);

            if (lookup is not null)
            {
                if (lookup.Contains(computedDigest))
                {
                    return true;
                }

                continue;
            }

            for (var k = 0; k < targetDigests.Count; k++)
            {
                if (computedDigest.Equals(targetDigests[k]))
                {
                    return true;
                }
            }
        }

        return false;
    }

    private static bool DigestMatchesHash(
        ReadOnlySpan<byte> computedHash,
        Digest expectedDigest,
        HashAlgorithm algorithm)
    {
        if (expectedDigest.Algorithm != algorithm || expectedDigest.Value is null)
        {
            return false;
        }

        try
        {
            Span<byte> expectedStack = stackalloc byte[64];
            if (Base64UrlEncoder.TryDecodeBytesForDigestComparison(
                    expectedDigest.Value, expectedStack, out var expectedLength))
            {
                return expectedLength == computedHash.Length &&
                       CryptographicOperations.FixedTimeEquals(computedHash, expectedStack[..expectedLength]);
            }
        }
        catch (Exception ex) when (ex is SdJwtException or ArgumentOutOfRangeException)
        {
            // Fall through to legacy Digest.Equals semantics for malformed/oversized values.
        }

        return new Digest(Base64UrlEncoder.Encode(computedHash), algorithm).Equals(expectedDigest);
    }
}
