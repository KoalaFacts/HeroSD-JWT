using HeroSdJwt.Encoding;
using HeroSdJwt.Models;
using HashAlgorithm = HeroSdJwt.Primitives.HashAlgorithm;

namespace HeroSdJwt.Tests.Unit.Models;

public class DigestEqualityContractTests
{
    [Fact]
    public void Should_NotEquateCanonicalAndPaddedDigestBytes_WhenBase64UrlPaddingDiffers()
    {
        var unpaddedValue = Base64UrlEncoder.Encode(new byte[32]);
        var canonical = new Digest(unpaddedValue, HashAlgorithm.Sha256);
        var padded = new Digest(unpaddedValue + "=", HashAlgorithm.Sha256);

        Assert.False(canonical.Equals(padded));
        Assert.False(padded.Equals(canonical));
        Assert.DoesNotContain(padded, new HashSet<Digest> { canonical });
    }

    [Fact]
    public void Should_CompareSameMalformedValueEqually_WithoutEquatingDistinctMalformedValues()
    {
        // The public constructor currently permits non-base64url values.
        // An IEquatable<T> value must still equal itself and an identical copy.
        var first = new Digest(new string('!', 6), HashAlgorithm.Sha256);
        var same = new Digest(new string('!', 6), HashAlgorithm.Sha256);
        var different = new Digest(new string('?', 6), HashAlgorithm.Sha256);

        Assert.True(first.Equals(first));
        Assert.True(first.Equals(same));
        Assert.Equal(first.GetHashCode(), same.GetHashCode());
        Assert.False(first.Equals(different));
    }
}
