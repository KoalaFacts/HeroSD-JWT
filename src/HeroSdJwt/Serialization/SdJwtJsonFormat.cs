namespace HeroSdJwt.Serialization;

/// <summary>
/// Identifies the RFC 9901 §8 JSON serialization syntax for an SD-JWT document.
/// </summary>
public enum SdJwtJsonFormat
{
    /// <summary>
    /// Flattened JWS JSON Serialization (single signature, RFC 9901 §8.2).
    /// </summary>
    Flattened = 0,

    /// <summary>
    /// General JWS JSON Serialization (one or more signatures, RFC 9901 §8.1).
    /// </summary>
    General = 1
}
