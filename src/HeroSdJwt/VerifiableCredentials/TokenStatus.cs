namespace HeroSdJwt.VerifiableCredentials;

/// <summary>
/// Well-known status categories defined by <c>draft-ietf-oauth-status-list</c>.
/// </summary>
public enum TokenStatusKind : byte
{
    /// <summary>
    /// The status of the token is valid, correct, or legal (value <c>0</c>).
    /// </summary>
    Valid = 0,

    /// <summary>
    /// The status of the token is revoked, annulled, taken back, recalled, or cancelled (value <c>1</c>).
    /// </summary>
    Invalid = 1,

    /// <summary>
    /// The status of the token is temporarily invalid, hanging, or debarred (value <c>2</c>).
    /// </summary>
    Suspended = 2,

    /// <summary>
    /// An application-specific or reserved status value (<c>&gt;= 3</c>).
    /// </summary>
    ApplicationSpecific = 3
}

/// <summary>
/// Represents a single entry read from a Token Status List bitstring.
/// </summary>
/// <param name="rawValue">The raw unsigned integer value stored at the status list index.</param>
public readonly struct TokenStatus(byte rawValue) : IEquatable<TokenStatus>
{
    /// <summary>
    /// Well-known <c>VALID</c> status (<c>0</c>).
    /// </summary>
    public static TokenStatus Valid => new(0);

    /// <summary>
    /// Well-known <c>INVALID</c> / revoked status (<c>1</c>).
    /// </summary>
    public static TokenStatus Invalid => new(1);

    /// <summary>
    /// Well-known <c>SUSPENDED</c> status (<c>2</c>).
    /// </summary>
    public static TokenStatus Suspended => new(2);

    /// <summary>
    /// Gets the raw unsigned integer status value from the bitstring.
    /// </summary>
    public byte RawValue { get; } = rawValue;

    /// <summary>
    /// Gets the well-known category for <see cref="RawValue"/>.
    /// </summary>
    public TokenStatusKind Kind => RawValue switch
    {
        0 => TokenStatusKind.Valid,
        1 => TokenStatusKind.Invalid,
        2 => TokenStatusKind.Suspended,
        _ => TokenStatusKind.ApplicationSpecific
    };

    /// <summary>
    /// Gets a value indicating whether the token status is <c>VALID</c> (<c>0</c>).
    /// </summary>
    public bool IsValid => RawValue == 0;

    /// <summary>
    /// Gets a value indicating whether the token status is <c>INVALID</c> (<c>1</c>).
    /// </summary>
    public bool IsInvalid => RawValue == 1;

    /// <summary>
    /// Gets a value indicating whether the token status is <c>SUSPENDED</c> (<c>2</c>).
    /// </summary>
    public bool IsSuspended => RawValue == 2;

    /// <inheritdoc />
    public bool Equals(TokenStatus other) => RawValue == other.RawValue;

    /// <inheritdoc />
    public override bool Equals(object? obj) => obj is TokenStatus other && Equals(other);

    /// <inheritdoc />
    public override int GetHashCode() => RawValue;

    /// <inheritdoc />
    public override string ToString() => Kind == TokenStatusKind.ApplicationSpecific
        ? $"ApplicationSpecific({RawValue})"
        : Kind.ToString();

    /// <summary>
    /// Equality operator.
    /// </summary>
    public static bool operator ==(TokenStatus left, TokenStatus right) => left.Equals(right);

    /// <summary>
    /// Inequality operator.
    /// </summary>
    public static bool operator !=(TokenStatus left, TokenStatus right) => !left.Equals(right);
}
