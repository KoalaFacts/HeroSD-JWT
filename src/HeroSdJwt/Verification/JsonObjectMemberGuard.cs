#if NET9_0_OR_GREATER || NETSTANDARD
using System.Runtime.InteropServices;
#endif
using System.Text.Json;

namespace HeroSdJwt.Verification;

/// <summary>
/// Rejects duplicate JSON object member names and malformed Unicode strings
/// without allocating for common small objects.
/// </summary>
internal static class JsonObjectMemberGuard
{
    private const int MAX_SMALL_OBJECT_MEMBERS = 8;

    // Disclosure values may contain objects at any nesting level. Reuse the
    // same unambiguous-name check as the JWT verifier without allocating a
    // collection for primitive values or arrays without object members.
    internal static bool HasInvalidOrDuplicateNamesRecursively(JsonElement value)
    {
        if (value.ValueKind == JsonValueKind.Object)
        {
            if (HasInvalidOrDuplicateNames(value))
            {
                return true;
            }

            foreach (var property in value.EnumerateObject())
            {
                if (HasInvalidOrDuplicateNamesRecursively(property.Value))
                {
                    return true;
                }
            }
        }
        else if (value.ValueKind == JsonValueKind.Array)
        {
            foreach (var element in value.EnumerateArray())
            {
                if (HasInvalidOrDuplicateNamesRecursively(element))
                {
                    return true;
                }
            }
        }
        else if (value.ValueKind == JsonValueKind.String)
        {
            return !Internal.JsonElementValidation.IsValidJsonString(value);
        }

        return false;
    }

    internal static bool HasInvalidOrDuplicateNames(JsonElement value)
    {
        if (value.ValueKind != JsonValueKind.Object)
        {
            return true;
        }

#if NET9_0_OR_GREATER || NETSTANDARD
        return HasInvalidOrDuplicateNamesUtf8(JsonMarshal.GetRawUtf8Value(value));
#else
        return HasInvalidOrDuplicateNamesManaged(value);
#endif
    }

#if NET9_0_OR_GREATER || NETSTANDARD
    private static bool HasInvalidOrDuplicateNamesUtf8(ReadOnlySpan<byte> objectUtf8)
    {
        var reader = new Utf8JsonReader(objectUtf8, isFinalBlock: true, state: default);
        if (!reader.Read() || reader.TokenType != JsonTokenType.StartObject)
        {
            return true;
        }

        Span<int> nameStarts = stackalloc int[MAX_SMALL_OBJECT_MEMBERS];
        Span<int> nameLengths = stackalloc int[MAX_SMALL_OBJECT_MEMBERS];
        var memberCount = 0;

        while (reader.Read())
        {
            if (reader.TokenType == JsonTokenType.EndObject)
            {
                return false;
            }

            if (reader.TokenType != JsonTokenType.PropertyName)
            {
                return true;
            }

            if (reader.HasValueSequence || memberCount >= MAX_SMALL_OBJECT_MEMBERS)
            {
                return HasInvalidOrDuplicateNamesUtf8Large(objectUtf8);
            }

            var rawName = reader.ValueSpan;
            if (rawName.IndexOf((byte)'\\') >= 0)
            {
                return HasInvalidOrDuplicateNamesUtf8Large(objectUtf8);
            }

            var start = (int)reader.TokenStartIndex + 1;
            var length = rawName.Length;
            for (var i = 0; i < memberCount; i++)
            {
                if (nameLengths[i] == length && objectUtf8.Slice(nameStarts[i], length).SequenceEqual(rawName))
                {
                    return true;
                }
            }

            nameStarts[memberCount] = start;
            nameLengths[memberCount] = length;
            memberCount++;

            if (!reader.Read())
            {
                return true;
            }

            if (reader.TokenType is JsonTokenType.StartObject or JsonTokenType.StartArray &&
                !reader.TrySkip())
            {
                return true;
            }
        }

        return true;
    }

    private static bool HasInvalidOrDuplicateNamesUtf8Large(ReadOnlySpan<byte> objectUtf8)
    {
        try
        {
            var reader = new Utf8JsonReader(objectUtf8, isFinalBlock: true, state: default);
            if (!reader.Read() || reader.TokenType != JsonTokenType.StartObject)
            {
                return true;
            }

            var seen = new HashSet<string>(StringComparer.Ordinal);
            while (reader.Read())
            {
                if (reader.TokenType == JsonTokenType.EndObject)
                {
                    return false;
                }

                if (reader.TokenType != JsonTokenType.PropertyName)
                {
                    return true;
                }

                var name = reader.GetString();
                if (name is null || !seen.Add(name))
                {
                    return true;
                }

                if (!reader.Read())
                {
                    return true;
                }

                if (reader.TokenType is JsonTokenType.StartObject or JsonTokenType.StartArray &&
                    !reader.TrySkip())
                {
                    return true;
                }
            }

            return true;
        }
        catch (InvalidOperationException)
        {
            return true;
        }
        catch (JsonException)
        {
            return true;
        }
    }
#else
    private static bool HasInvalidOrDuplicateNamesManaged(JsonElement value)
    {
        try
        {
            var count = 0;
            foreach (var _ in value.EnumerateObject())
            {
                if (++count > MAX_SMALL_OBJECT_MEMBERS)
                {
                    // Keep large untrusted objects linear-time.
                    var seen = new HashSet<string>(StringComparer.Ordinal);
                    foreach (var property in value.EnumerateObject())
                    {
                        if (!seen.Add(property.Name))
                        {
                            return true;
                        }
                    }

                    return false;
                }
            }

            // Most JWTs have a small number of claims, so avoid a HashSet.
            var index = 0;
            foreach (var property in value.EnumerateObject())
            {
                var name = property.Name;
                var candidateIndex = 0;
                foreach (var candidate in value.EnumerateObject())
                {
                    if (candidateIndex++ > index && candidate.NameEquals(name))
                    {
                        return true;
                    }
                }

                index++;
            }

            return false;
        }
        catch (InvalidOperationException)
        {
            // JsonProperty.Name throws for malformed escaped Unicode surrogate
            // pairs. Never leak that exception from a public validation API.
            return true;
        }
    }
#endif
}
