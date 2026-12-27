namespace HeroSdJwt.Verification;

/// <summary>
/// Separates compact JWS segments without an unbounded Split position buffer.
/// Do not allocate any segment strings unless exactly two dots exist.
/// </summary>
internal static class CompactJwtSplitter
{
    internal static bool TryFindSeparators(ReadOnlySpan<char> jwt, out int firstDot, out int secondDot)
    {
        firstDot = jwt.IndexOf('.');
        if (firstDot < 0)
        {
            secondDot = -1;
            return false;
        }

        var remainder = jwt[(firstDot + 1)..];
        var relativeSecond = remainder.IndexOf('.');
        if (relativeSecond < 0 || remainder[(relativeSecond + 1)..].IndexOf('.') >= 0)
        {
            secondDot = -1;
            return false;
        }

        secondDot = firstDot + 1 + relativeSecond;
        return true;
    }

    internal static string[]? Split(string jwt) =>
        TryFindSeparators(jwt.AsSpan(), out var first, out var second)
            ? [jwt[..first], jwt[(first + 1)..second], jwt[(second + 1)..]]
            : null;
}
