using HeroSdJwt.Primitives;

namespace HeroSdJwt.Serialization;

/// <summary>
/// Configuration and resource-limit options for <see cref="SdJwtJsonSerializer"/>.
/// </summary>
public sealed class SdJwtJsonSerializationOptions
{
    /// <summary>
    /// Gets or sets the maximum accepted UTF-8 JSON document size in bytes.
    /// Defaults to 128 KiB (131,072 bytes). Valid range: 1,024 to 1,048,576 bytes.
    /// </summary>
    public int MaxJsonBytes { get; init; } = 131_072;

    /// <summary>
    /// Gets or sets the maximum number of signature entries permitted in General JSON Serialization.
    /// Defaults to 16. Valid range: 1 to 64.
    /// </summary>
    public int MaxSignatures { get; init; } = 16;

    /// <summary>
    /// Gets or sets the maximum number of disclosures permitted in an SD-JWT JSON document.
    /// Defaults to <see cref="Constants.MAX_DISCLOSURES"/> (100).
    /// </summary>
    public int MaxDisclosures { get; init; } = Constants.MAX_DISCLOSURES;

    /// <summary>
    /// Gets or sets whether serialized JSON output is indented. Defaults to <see langword="false"/>.
    /// </summary>
    public bool WriteIndented { get; init; } = false;

    /// <summary>
    /// Validates all configured limits and throws on out-of-range values.
    /// </summary>
    public void Validate()
    {
        if (MaxJsonBytes is < 1024 or > 1_048_576)
        {
            throw new ArgumentOutOfRangeException(
                nameof(MaxJsonBytes),
                MaxJsonBytes,
                "MaxJsonBytes must be between 1,024 and 1,048,576 bytes.");
        }

        if (MaxSignatures is < 1 or > 64)
        {
            throw new ArgumentOutOfRangeException(
                nameof(MaxSignatures),
                MaxSignatures,
                "MaxSignatures must be between 1 and 64.");
        }

        if (MaxDisclosures is < 0 or > Constants.MAX_DISCLOSURES)
        {
            throw new ArgumentOutOfRangeException(
                nameof(MaxDisclosures),
                MaxDisclosures,
                $"MaxDisclosures must be between 0 and {Constants.MAX_DISCLOSURES}.");
        }
    }
}
