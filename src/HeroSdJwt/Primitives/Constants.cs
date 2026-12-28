#if !NETSTANDARD
using System.Collections.Frozen;
#else
using System.Collections.ObjectModel;
#endif

namespace HeroSdJwt.Primitives;

/// <summary>
/// Contains constant values used throughout the SD-JWT library.
/// </summary>
public static class Constants
{
    /// <summary>
    /// The claim name for the selective disclosure array in the JWT payload.
    /// </summary>
    public const string SD_CLAIM_NAME = "_sd";

    /// <summary>
    /// The claim name for the hash algorithm in the JWT payload.
    /// </summary>
    public const string SD_ALG_CLAIM_NAME = "_sd_alg";

    /// <summary>
    /// The claim name for the confirmation claim (holder's public key) in the JWT payload.
    /// Used for key binding.
    /// </summary>
    public const string CNF_CLAIM_NAME = "cnf";

    /// <summary>
    /// The claim name for nonce in the key binding JWT.
    /// </summary>
    public const string NONCE_CLAIM_NAME = "nonce";

    /// <summary>
    /// The claim name for audience in the key binding JWT.
    /// </summary>
    public const string AUDIENCE_CLAIM_NAME = "aud";

    /// <summary>
    /// The claim name for issued at time in the key binding JWT.
    /// </summary>
    public const string ISSUED_AT_CLAIM_NAME = "iat";

    /// <summary>
    /// The claim name for the SD-JWT hash in the key binding JWT.
    /// </summary>
    public const string SD_HASH_CLAIM_NAME = "sd_hash";

    /// <summary>
    /// The minimum recommended salt length in bytes (128 bits = 16 bytes).
    /// </summary>
    public const int MINIMUM_SALT_LENGTH_BYTES = 16;

    /// <summary>
    /// The maximum number of disclosures allowed in an SD-JWT presentation.
    /// Prevents DoS attacks via excessive disclosures.
    /// </summary>
    public const int MAX_DISCLOSURES = 100;

    /// <summary>
    /// The maximum size of a JWT string in bytes.
    /// Prevents DoS attacks via excessively large JWT payloads.
    /// </summary>
    public const int MAX_JWT_SIZE_BYTES = 65536; // 64 KB

#if NETSTANDARD
    private static readonly HashSet<string> _reservedClaimsSet =
    [
        with(StringComparer.Ordinal),
        "iss",   // Issuer - identifies who created the JWT
        "aud",   // Audience - identifies intended recipients
        "exp",   // Expiration - critical for validity window
        "nbf",   // Not Before - critical for validity window
        "cnf",   // Confirmation - holder public key for key binding
        "iat",   // Issued At - important for replay prevention
        "sub",   // Subject - often security-sensitive identity
        "jti",   // JWT ID - important for deduplication/tracking
        "_sd",   // Selective Disclosure array - internal SD-JWT claim
        "_sd_alg" // Hash algorithm - internal SD-JWT claim
    ];

    /// <summary>
    /// Security-critical JWT claims that MUST NOT be selectively disclosable.
    /// Per SD-JWT spec section 5.3, these claims are critical for evaluating authenticity and validity.
    /// </summary>
    public static readonly IReadOnlyCollection<string> ReservedClaims =
        new ReadOnlyCollection<string>([.. _reservedClaimsSet]);
#else
    private static readonly FrozenSet<string> _reservedClaimsSet = new HashSet<string>
    {
        "iss",   // Issuer - identifies who created the JWT
        "aud",   // Audience - identifies intended recipients
        "exp",   // Expiration - critical for validity window
        "nbf",   // Not Before - critical for validity window
        "cnf",   // Confirmation - holder public key for key binding
        "iat",   // Issued At - important for replay prevention
        "sub",   // Subject - often security-sensitive identity
        "jti",   // JWT ID - important for deduplication/tracking
        "_sd",   // Selective Disclosure array - internal SD-JWT claim
        "_sd_alg" // Hash algorithm - internal SD-JWT claim
    }.ToFrozenSet(StringComparer.Ordinal);

    /// <summary>
    /// Security-critical JWT claims that MUST NOT be selectively disclosable.
    /// Per SD-JWT spec section 5.3, these claims are critical for evaluating authenticity and validity.
    /// </summary>
    public static readonly IReadOnlyCollection<string> ReservedClaims = _reservedClaimsSet;
#endif

    /// <summary>
    /// Checks whether <paramref name="claimName"/> is a security-critical reserved JWT claim
    /// using ordinal case-sensitive comparison.
    /// </summary>
    /// <param name="claimName">The claim name to check.</param>
    /// <returns><see langword="true"/> if reserved; otherwise <see langword="false"/>.</returns>
    public static bool IsReservedClaim(string claimName) =>
        _reservedClaimsSet.Contains(claimName);

    /// <summary>
    /// Maximum age of key binding JWT in seconds (default: 5 minutes).
    /// KB-JWTs older than this are rejected to prevent replay attacks.
    /// </summary>
    public const int MAX_KEY_BINDING_JWT_AGE_SECONDS = 300;

    /// <summary>
    /// The separator character used in combined SD-JWT presentation format.
    /// </summary>
    public const char COMBINED_FORMAT_SEPARATOR = '~';

    /// <summary>
    /// The default hash algorithm for SD-JWT.
    /// </summary>
    public const string DEFAULT_HASH_ALGORITHM_NAME = "sha-256";

    /// <summary>
    /// Mapping of hash algorithm enum to string representation in JWT.
    /// </summary>
    public static readonly IReadOnlyDictionary<HashAlgorithm, string> HashAlgorithmNames =
#if NETSTANDARD
        new ReadOnlyDictionary<HashAlgorithm, string>(
            new Dictionary<HashAlgorithm, string>
            {
                { HashAlgorithm.Sha256, "sha-256" },
                { HashAlgorithm.Sha384, "sha-384" },
                { HashAlgorithm.Sha512, "sha-512" }
            });
#else
        new Dictionary<HashAlgorithm, string>
        {
            { HashAlgorithm.Sha256, "sha-256" },
            { HashAlgorithm.Sha384, "sha-384" },
            { HashAlgorithm.Sha512, "sha-512" }
        }.ToFrozenDictionary();
#endif

    /// <summary>
    /// Reverse mapping of hash algorithm string to enum.
    /// </summary>
    public static readonly IReadOnlyDictionary<string, HashAlgorithm> HashAlgorithmFromName =
#if NETSTANDARD
        new ReadOnlyDictionary<string, HashAlgorithm>(
            new Dictionary<string, HashAlgorithm>(StringComparer.Ordinal)
            {
                { "sha-256", HashAlgorithm.Sha256 },
                { "sha-384", HashAlgorithm.Sha384 },
                { "sha-512", HashAlgorithm.Sha512 }
            });
#else
        new Dictionary<string, HashAlgorithm>
        {
            { "sha-256", HashAlgorithm.Sha256 },
            { "sha-384", HashAlgorithm.Sha384 },
            { "sha-512", HashAlgorithm.Sha512 }
        }.ToFrozenDictionary(StringComparer.Ordinal);
#endif
}
