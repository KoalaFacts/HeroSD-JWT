#if NET9_0_OR_GREATER || NETSTANDARD
using System.Runtime.InteropServices;
#endif
using System.Text.Json;

namespace HeroSdJwt.Internal;

/// <summary>
/// Allocation-minimizing <see cref="JsonElement"/> string validation helpers.
/// </summary>
internal static class JsonElementValidation
{
    /// <summary>
    /// Validates that <paramref name="element"/> is a JSON string without unpaired UTF-16 surrogates.
    /// Avoids allocating a managed <see cref="string"/> when the raw UTF-8 token has no escape sequences
    /// on runtimes supporting <c>JsonMarshal</c> (<c>.NET 9+</c> and <c>.NET Standard 2.0/2.1</c>).
    /// </summary>
    internal static bool IsValidJsonString(JsonElement element)
    {
        if (element.ValueKind != JsonValueKind.String)
        {
            return false;
        }

#if NET9_0_OR_GREATER || NETSTANDARD
        // DecodeUtf8Pooled already validated strict UTF-8, so an unescaped JSON string
        // cannot contain unpaired UTF-16 surrogates.
        if (JsonMarshal.GetRawUtf8Value(element).IndexOf((byte)'\\') < 0)
        {
            return true;
        }
#endif
        try
        {
            return element.GetString() is not null;
        }
        catch (InvalidOperationException)
        {
            return false;
        }
    }
}
