using HeroSdJwt.Cryptography;
using HeroSdJwt.Encoding;
using HeroSdJwt.Exceptions;
using HeroSdJwt.Internal;
using HeroSdJwt.Issuance;
using HeroSdJwt.KeyBinding;
using HeroSdJwt.Models;
using HeroSdJwt.Primitives;
using HeroSdJwt.Verification;
using System.Buffers;
using System.Diagnostics.Tracing;
using System.Security.Cryptography;
using HashAlgorithm = HeroSdJwt.Primitives.HashAlgorithm;

namespace HeroSdJwt.Tests.Security;

/// <summary>
/// Serializes allocation-sensitive tests away from <see cref="EventListener"/>
/// subscribers of <c>System.Buffers.ArrayPoolEventSource</c>, because enabling that EventSource
/// allocates event payload objects on every <c>ArrayPool.Rent/Return</c> across the process.
/// </summary>
[CollectionDefinition("AllocationAndPoolEvents", DisableParallelization = true)]
public sealed class AllocationAndPoolEventsCollection;

/// <summary>
/// Regression tests verifying zero heap allocations on standard digest
/// equality/hashing hot paths, canonical span decoding in
/// <see cref="Base64UrlEncoder"/>, and single-pass JWT verification paths.
/// </summary>
[Collection("AllocationAndPoolEvents")]
public class HotPathAllocationTests
{
    [Theory]
    [InlineData(HashAlgorithm.Sha256, 32)]
    [InlineData(HashAlgorithm.Sha384, 48)]
    [InlineData(HashAlgorithm.Sha512, 64)]
    public void Should_AllocateZeroBytes_When_ComparingOrHashingStandardDigests(
        HashAlgorithm algorithm,
        int digestByteLength)
    {
        var raw = RandomNumberGenerator.GetBytes(digestByteLength);
        var unpadded = Base64UrlEncoder.Encode(raw);
        var padded = ToPaddedBase64Url(raw);

        var digestA = new Digest(unpadded, algorithm);
        var digestB = new Digest(unpadded, algorithm);
        var digestPadded = new Digest(padded, algorithm);

        // Warm up JIT and static initialization.
        Assert.True(digestA.Equals(digestB));
        Assert.Equal(digestA.GetHashCode(), digestB.GetHashCode());
        if (padded != unpadded)
        {
            Assert.False(digestA.Equals(digestPadded));
        }

        var eqBefore = GC.GetAllocatedBytesForCurrentThread();
        var equal = false;
        for (var i = 0; i < 64; i++)
        {
            equal = digestA.Equals(digestB);
        }
        var eqAllocated = GC.GetAllocatedBytesForCurrentThread() - eqBefore;

        var hashBefore = GC.GetAllocatedBytesForCurrentThread();
        var hash = 0;
        for (var i = 0; i < 64; i++)
        {
            hash ^= digestA.GetHashCode() ^ digestB.GetHashCode();
        }
        var hashAllocated = GC.GetAllocatedBytesForCurrentThread() - hashBefore;

        GC.KeepAlive(hash);
        Assert.True(equal);
        Assert.Equal(0, eqAllocated);
        Assert.Equal(0, hashAllocated);
    }

    [Fact]
    public void Should_PreserveStrictUtf8Contract_When_DecodingUtf8Bytes()
    {
        var validText = /*lang=json,strict*/ """{"greeting":"こんにちは 🌍","ok":true}""";
        var validEncoded = Base64UrlEncoder.Encode(validText);

        var utf8Bytes = Base64UrlEncoder.DecodeUtf8Bytes(validEncoded);
        Assert.Equal(validText, System.Text.Encoding.UTF8.GetString(utf8Bytes));

        var spanBytes = Base64UrlEncoder.DecodeUtf8Bytes(validEncoded.AsSpan());
        Assert.Equal(utf8Bytes, spanBytes);

        // Invalid UTF-8 byte sequence (lone continuation + truncated multibyte).
        var invalidUtf8Encoded = Base64UrlEncoder.Encode([0xFF, 0xFE, 0xC3, 0x28]);
        var ex = Assert.Throws<SdJwtException>(() => Base64UrlEncoder.DecodeUtf8Bytes(invalidUtf8Encoded));
        Assert.Equal(ErrorCode.InvalidInput, ex.ErrorCode);
    }

    [Fact]
    public void Should_DecodeCanonicallyIntoSpan_And_RejectInvalidOrOversizedInput()
    {
        var raw = RandomNumberGenerator.GetBytes(64);
        var encoded = Base64UrlEncoder.Encode(raw);
        Span<byte> dest = stackalloc byte[64];

        Assert.True(Base64UrlEncoder.TryDecodeBytes(encoded.AsSpan(), dest, out var written));
        Assert.Equal(64, written);
        Assert.True(raw.AsSpan().SequenceEqual(dest));

        // 65 unpadded bytes into 64-byte destination must return false (not throw).
        var oversize = Base64UrlEncoder.Encode(RandomNumberGenerator.GetBytes(65));
        Assert.False(Base64UrlEncoder.TryDecodeBytes(oversize.AsSpan(), dest, out var oversizeWritten));
        Assert.Equal(0, oversizeWritten);

        // Padding, whitespace, invalid chars, and length % 4 == 1 must throw SdJwtException.
        string[] invalidInputs =
        [
            ToPaddedBase64Url(RandomNumberGenerator.GetBytes(31)), // contains '='
            "abc def",
            "abc$def",
            "abcde"
        ];
        foreach (var invalid in invalidInputs)
        {
            var ex = Assert.Throws<SdJwtException>(() =>
            {
                Span<byte> buf = stackalloc byte[64];
                _ = Base64UrlEncoder.TryDecodeBytes(invalid.AsSpan(), buf, out _);
            });
            Assert.Equal(ErrorCode.InvalidInput, ex.ErrorCode);
        }
    }

    [Fact]
    public void Should_VerifyHmacJwtWithKeyResolver_InSingleHeaderParsePass()
    {
        var key = KeyGenerator.Instance.GenerateHmacKey(256);
        var wrongKey = KeyGenerator.Instance.GenerateHmacKey(256);
        var jwt = new JwtSigner().CreateJwt(
            new Dictionary<string, object> { ["sub"] = "user-123" },
            key,
            SignatureAlgorithm.HS256,
            keyId: "k1");

        var validator = new SignatureValidator();
        byte[]? Resolver(string kid)
        {
            return kid == "k1" ? key : null;
        }

        byte[]? WrongResolver(string kid)
        {
            return kid == "k1" ? wrongKey : null;
        }

        Assert.True(validator.VerifyJwtSignature(jwt, Resolver, null, HeroSdJwt.Primitives.VerificationKeyType.Symmetric));
        Assert.False(validator.VerifyJwtSignature(jwt, WrongResolver, null, HeroSdJwt.Primitives.VerificationKeyType.Symmetric));
        var missingEx = Assert.Throws<SdJwtException>(() => validator.VerifyJwtSignature(jwt, _ => null, null, HeroSdJwt.Primitives.VerificationKeyType.Symmetric));
        Assert.Equal(ErrorCode.KeyIdNotFound, missingEx.ErrorCode);

        // Single-pass resolver path must stay tightly bounded (only the resolved kid string).
        KeyResolver resolverDelegate = Resolver;
        for (var i = 0; i < 8; i++)
        {
            _ = validator.VerifyJwtSignature(jwt, resolverDelegate, null, HeroSdJwt.Primitives.VerificationKeyType.Symmetric);
        }

        var before = GC.GetAllocatedBytesForCurrentThread();
        var resolverAllValid = true;
        for (var i = 0; i < 32; i++)
        {
            resolverAllValid &= validator.VerifyJwtSignature(jwt, resolverDelegate, null, HeroSdJwt.Primitives.VerificationKeyType.Symmetric);
        }

        var perCallBytes = (GC.GetAllocatedBytesForCurrentThread() - before) / 32;
        Assert.True(resolverAllValid);
        Assert.True(perCallBytes <= 64, $"Expected single-pass HMAC resolver verify <= 64 B/call, got {perCallBytes} B/call.");

        // Direct-key HMAC verify should allocate 0 bytes with stack header + Utf8JsonReader.
        for (var i = 0; i < 8; i++)
        {
            _ = validator.VerifyJwtSignature(jwt, key, HeroSdJwt.Primitives.VerificationKeyType.Symmetric);
        }

        var directAllValid = true;
        var directBefore = GC.GetAllocatedBytesForCurrentThread();
        for (var i = 0; i < 32; i++)
        {
            directAllValid &= validator.VerifyJwtSignature(jwt, key, HeroSdJwt.Primitives.VerificationKeyType.Symmetric);
        }

        var directAllocated = GC.GetAllocatedBytesForCurrentThread() - directBefore;
        Assert.True(directAllValid);
        Assert.Equal(0, directAllocated);
    }

    [Theory]
    [InlineData(SignatureAlgorithm.HS256, 32)]
    [InlineData(SignatureAlgorithm.HS384, 48)]
    [InlineData(SignatureAlgorithm.HS512, 64)]
    public void Should_AllocateZeroBytes_When_VerifyingDirectHmacJwt(SignatureAlgorithm algorithm, int keySizeBytes)
    {
        var key = RandomNumberGenerator.GetBytes(keySizeBytes);
        var jwt = new JwtSigner().CreateJwt(
            new Dictionary<string, object> { ["sub"] = "user-123" },
            key,
            algorithm);
        var validator = new SignatureValidator();

        for (var i = 0; i < 8; i++)
        {
            Assert.True(validator.VerifyJwtSignature(jwt, key, HeroSdJwt.Primitives.VerificationKeyType.Symmetric));
        }

        var allValid = true;
        var before = GC.GetAllocatedBytesForCurrentThread();
        for (var i = 0; i < 32; i++)
        {
            allValid &= validator.VerifyJwtSignature(jwt, key, HeroSdJwt.Primitives.VerificationKeyType.Symmetric);
        }

        var allocated = GC.GetAllocatedBytesForCurrentThread() - before;
        Assert.True(allValid);
        Assert.Equal(0, allocated);
    }

    [Theory]
    [InlineData(SignatureAlgorithm.HS256, 32, 32)]
    [InlineData(SignatureAlgorithm.HS384, 48, 48)]
    [InlineData(SignatureAlgorithm.HS512, 64, 64)]
    public void Should_AllocateZeroBytes_When_SigningHmacViaTrySign(
        SignatureAlgorithm algorithm,
        int keySizeBytes,
        int expectedSigBytes)
    {
        var key = RandomNumberGenerator.GetBytes(keySizeBytes);
        ReadOnlySpan<byte> data = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjMifQ"u8;
        Span<byte> sig = stackalloc byte[64];

        for (var i = 0; i < 8; i++)
        {
            var ok = algorithm switch
            {
                SignatureAlgorithm.HS256 => CryptoBackend.TrySignHmacSha256(data, key, sig, out _),
                SignatureAlgorithm.HS384 => CryptoBackend.TrySignHmacSha384(data, key, sig, out _),
                _ => CryptoBackend.TrySignHmacSha512(data, key, sig, out _)
            };
            Assert.True(ok);
        }

        var allOk = true;
        var writtenTotal = 0;
        var before = GC.GetAllocatedBytesForCurrentThread();
        for (var i = 0; i < 32; i++)
        {
            int written;
            allOk &= algorithm switch
            {
                SignatureAlgorithm.HS256 => CryptoBackend.TrySignHmacSha256(data, key, sig, out written),
                SignatureAlgorithm.HS384 => CryptoBackend.TrySignHmacSha384(data, key, sig, out written),
                _ => CryptoBackend.TrySignHmacSha512(data, key, sig, out written)
            };
            writtenTotal += written;
        }

        var allocated = GC.GetAllocatedBytesForCurrentThread() - before;
        Assert.True(allOk);
        Assert.Equal(32 * expectedSigBytes, writtenTotal);
        Assert.Equal(0, allocated);
    }

    [Fact]
    public void Should_RejectMalformedAndDuplicateEscapedJoseHeaders_InJoseHeaderReader()
    {
        // Valid header with interned algorithm and extracted kid.
        Assert.True(JoseHeaderReader.TryParse(/*lang=json,strict*/ """{"alg":"ES256","typ":"kb+jwt","kid":"k1"}"""u8, extractKeyId: true, out var valid));
        Assert.False(valid.HasInvalidOrUnsupportedParameters);
        Assert.Equal("ES256", valid.Algorithm);
        Assert.True(valid.IsKeyBindingJwtType);
        Assert.Equal("k1", valid.KeyId);

        // Duplicate plain keys, duplicate escaped alias, crit, escaped crit, b64,
        // non-string registered parameters, and unpaired escaped surrogates.
        string[] invalidHeaders =
        [
            /*lang=json,strict*/
                                 """{"alg":"HS256","alg":"HS256"}""",
            /*lang=json,strict*/
            """{"alg":"HS256","\u0061lg":"HS256"}""",
            /*lang=json,strict*/
            """{"alg":"HS256","crit":["exp"]}""",
            /*lang=json,strict*/
            """{"alg":"HS256","\u0063rit":["exp"]}""",
            /*lang=json,strict*/
            """{"alg":"HS256","b64":false}""",
            /*lang=json,strict*/
            """{"alg":123}""",
            /*lang=json,strict*/
            """{"alg":"HS256","kid":42}""",
            /*lang=json,strict*/
            """{"alg":"HS256","typ":true}""",
            /*lang=json,strict*/
            """{"alg":"HS256","cty":[]}""",
            /*lang=json,strict*/
            """{"alg":"HS256","kid":"\uD800"}""",
            /*lang=json,strict*/
            """{"alg":"HS256","\uD800":"x"}""",
            /*lang=json,strict*/
            """{"a":1,"b":2,"c":3,"d":4,"e":5,"f":6,"g":7,"h":8,"i":9,"a":10}"""
        ];

        foreach (var json in invalidHeaders)
        {
            var bytes = System.Text.Encoding.UTF8.GetBytes(json);
            Assert.True(JoseHeaderReader.TryParse(bytes, extractKeyId: true, out var parsed), $"Expected parseable JSON with invalid flag: {json}");
            Assert.True(parsed.HasInvalidOrUnsupportedParameters, $"Expected rejection for: {json}");
        }

        // Trailing JSON tokens must fail TryParse.
        Assert.False(JoseHeaderReader.TryParse("""{"alg":"HS256"} {}"""u8, extractKeyId: false, out _));
        Assert.False(JoseHeaderReader.TryParse("""{"alg":"HS256"""u8, extractKeyId: false, out _));

        // More than 8 distinct valid members must pass.
        var nineValid = /*lang=json,strict*/ """{"a":1,"b":2,"c":3,"d":4,"e":5,"f":6,"g":7,"h":8,"alg":"HS256"}"""u8;
        Assert.True(JoseHeaderReader.TryParse(nineValid, extractKeyId: false, out var nine));
        Assert.False(nine.HasInvalidOrUnsupportedParameters);
        Assert.Equal("HS256", nine.Algorithm);
    }

    [Theory]
    [InlineData(HashAlgorithm.Sha256)]
    [InlineData(HashAlgorithm.Sha384)]
    [InlineData(HashAlgorithm.Sha512)]
    public void Should_AllocateZeroBytes_When_ValidatingSingleAndSmallBatchDigests(HashAlgorithm algorithm)
    {
        var calculator = new DigestCalculator();
        var validator = new DigestValidator(calculator);

        string[] disclosures =
        [
            Base64UrlEncoder.Encode("""["salt-0","claim0","value0"]"""),
            Base64UrlEncoder.Encode("""["salt-1","claim1","value1"]"""),
            Base64UrlEncoder.Encode("""["salt-2","claim2","value2"]""")
        ];
        Digest[] expected =
        [
            new Digest(calculator.ComputeDigest(disclosures[0], algorithm), algorithm),
            new Digest(calculator.ComputeDigest(disclosures[1], algorithm), algorithm),
            new Digest(calculator.ComputeDigest(disclosures[2], algorithm), algorithm)
        ];

        // Warm up JIT and static initialization.
        Assert.True(validator.ValidateDigest(disclosures[0], expected[0], algorithm));
        Assert.True(validator.ValidateAllDigests(disclosures, expected, algorithm));

        var singleAllValid = true;
        var singleBefore = GC.GetAllocatedBytesForCurrentThread();
        for (var i = 0; i < 32; i++)
        {
            singleAllValid &= validator.ValidateDigest(disclosures[0], expected[0], algorithm);
        }

        var singleAllocated = GC.GetAllocatedBytesForCurrentThread() - singleBefore;
        Assert.True(singleAllValid);
        Assert.Equal(0, singleAllocated);

        var batchAllValid = true;
        var batchBefore = GC.GetAllocatedBytesForCurrentThread();
        for (var i = 0; i < 32; i++)
        {
            batchAllValid &= validator.ValidateAllDigests(disclosures, expected, algorithm);
        }

        var batchAllocated = GC.GetAllocatedBytesForCurrentThread() - batchBefore;
        Assert.True(batchAllValid);
        Assert.Equal(0, batchAllocated);
    }

    [Fact]
    public void Should_ReturnPooledBuffer_When_DecodingUtf8PooledSucceedsOrThrows()
    {
        const string payload = /*lang=json,strict*/ """{"sub":"alice","msg":"こんにちは"}""";
        var encoded = Base64UrlEncoder.Encode(payload);
        var invalidUtf8 = Base64UrlEncoder.Encode([0xFF, 0xFE, 0xC3, 0x28]);

        // Warm pool & EventSource before measuring.
        using (var warm = Base64UrlEncoder.DecodeUtf8Pooled(encoded.AsSpan()))
        {
            Assert.Equal(payload, System.Text.Encoding.UTF8.GetString(warm.Span));
        }

        using var listener = new HostPoolListener();
        using (var lease = Base64UrlEncoder.DecodeUtf8Pooled(encoded.AsSpan()))
        {
            Assert.Equal(payload, System.Text.Encoding.UTF8.GetString(lease.Span));
        }

        Assert.Throws<SdJwtException>(() => Base64UrlEncoder.DecodeUtf8Pooled(invalidUtf8.AsSpan()));
        Assert.Throws<SdJwtException>(() => Base64UrlEncoder.DecodeUtf8Pooled("abc=def=".AsSpan()));
        Assert.Throws<SdJwtException>(() => Base64UrlEncoder.DecodeUtf8Pooled("abcde".AsSpan()));

        Assert.True(listener.Rented > 0, "Expected DecodeUtf8Pooled to rent from ArrayPool<byte>.Shared.");
        Assert.Equal(listener.Rented, listener.Returned);
    }

    [Fact]
    public void Should_ReusePooledByteBufferWriter_WithZeroSteadyStateAllocation()
    {
        // Exercise growth past initial capacity and nested re-entrant rent.
        using (var outer = PooledByteBufferWriter.Rent(256))
        {
            var outerSpan = outer.GetSpan(512);
            outerSpan[..512].Fill(0xAA);
            outer.Advance(512);

            using (var inner = PooledByteBufferWriter.Rent(256))
            {
                var innerSpan = inner.GetSpan(16);
                innerSpan[..16].Fill(0x55);
                inner.Advance(16);
                Assert.Equal(16, inner.WrittenCount);
            }

            Assert.Equal(512, outer.WrittenCount);
            Assert.Equal((byte)0xAA, outer.WrittenSpan[0]);
            Assert.Equal((byte)0xAA, outer.WrittenSpan[511]);
        }

        // Warm steady-state path before measuring so xUnit assertion helpers
        // or one-time pool growth do not skew the allocation check.
        for (var i = 0; i < 4; i++)
        {
            using var warm = PooledByteBufferWriter.Rent(256);
            var warmSpan = warm.GetSpan(128);
            warmSpan[..128].Fill((byte)i);
            warm.Advance(128);
        }

        // Steady-state repeated write must allocate 0 bytes.
        var writtenTotal = 0;
        var before = GC.GetAllocatedBytesForCurrentThread();
        for (var i = 0; i < 64; i++)
        {
            using var writer = PooledByteBufferWriter.Rent(256);
            var span = writer.GetSpan(128);
            span[..128].Fill((byte)i);
            writer.Advance(128);
            writtenTotal += writer.WrittenCount;
        }

        var allocated = GC.GetAllocatedBytesForCurrentThread() - before;
        Assert.Equal(64 * 128, writtenTotal);
        Assert.Equal(0, allocated);
    }

    private sealed class HostPoolListener : EventListener
    {
        private readonly int _threadId = Environment.CurrentManagedThreadId;

        public HostPoolListener()
        {
            var warmup = ArrayPool<byte>.Shared.Rent(16);
            ArrayPool<byte>.Shared.Return(warmup);
            foreach (var source in EventSource.GetSources())
            {
                if (IsHostArrayPoolEventSource(source))
                {
                    EnableEvents(source, EventLevel.Verbose);
                }
            }

            var probe = ArrayPool<byte>.Shared.Rent(16);
            ArrayPool<byte>.Shared.Return(probe);
            Rented = 0;
            Returned = 0;
        }

        public int Rented { get; private set; }

        public int Returned { get; private set; }

        protected override void OnEventSourceCreated(EventSource eventSource)
        {
            if (IsHostArrayPoolEventSource(eventSource))
            {
                EnableEvents(eventSource, EventLevel.Verbose);
            }
        }

        protected override void OnEventWritten(EventWrittenEventArgs eventData)
        {
            if (Environment.CurrentManagedThreadId != _threadId)
            {
                return;
            }

            if (eventData.EventName == "BufferRented")
            {
                Rented++;
            }
            else if (eventData.EventName == "BufferReturned")
            {
                Returned++;
            }
        }

        private static bool IsHostArrayPoolEventSource(EventSource eventSource) =>
            eventSource.Name == "System.Buffers.ArrayPoolEventSource" &&
            eventSource.GetType().Assembly == typeof(ArrayPool<byte>).Assembly;
    }

    [Fact]
    public void Should_ValidateKeyBindingWithSpanSignatureDecode_And_RejectBadSignatures()
    {
        using var holder = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var priv = holder.ExportECPrivateKey();
        var pub = holder.ExportSubjectPublicKeyInfo();

        var kbJwt = new KeyBindingGenerator().CreateKeyBindingJwt(priv, "hash-1", "https://rp.example", "nonce-1");
        var validator = new KeyBindingValidator();

        Assert.True(validator.ValidateKeyBinding(kbJwt, pub, "hash-1", "https://rp.example", "nonce-1"));

        var parts = kbJwt.Split('.');
        var sig = Base64UrlEncoder.DecodeBytes(parts[2]);
        sig[^1] ^= 1;
        Assert.False(validator.ValidateKeyBinding($"{parts[0]}.{parts[1]}.{Base64UrlEncoder.Encode(sig)}", pub, "hash-1", "https://rp.example", "nonce-1"));
        Assert.False(validator.ValidateKeyBinding($"{parts[0]}.{parts[1]}.{Base64UrlEncoder.Encode(sig[..63])}", pub, "hash-1", "https://rp.example", "nonce-1"));
        Assert.False(validator.ValidateKeyBinding($"{parts[0]}.{parts[1]}.{Base64UrlEncoder.Encode([.. sig, 0x00])}", pub, "hash-1", "https://rp.example", "nonce-1"));
    }

    [Fact]
    public void Should_AllocateZeroBytes_When_ExtractingAndEncodingEcdsaP256Coordinates()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var spki = ecdsa.ExportSubjectPublicKeyInfo();
        Span<byte> x = stackalloc byte[32];
        Span<byte> y = stackalloc byte[32];
        Span<byte> encoded = stackalloc byte[128];

        // Warm up JIT and static initialization.
        CryptoBackend.ExtractEcdsaP256Coordinates(spki, x, y);
        Assert.True(CryptoBackend.TryEncodeEcdsaP256Spki(x, y, encoded, out var written));
        Assert.Equal(spki.Length, written);
        Assert.True(spki.AsSpan().SequenceEqual(encoded[..written]));

        var before = GC.GetAllocatedBytesForCurrentThread();
        for (var i = 0; i < 64; i++)
        {
            CryptoBackend.ExtractEcdsaP256Coordinates(spki, x, y);
            _ = CryptoBackend.TryEncodeEcdsaP256Spki(x, y, encoded, out _);
        }
        var allocated = GC.GetAllocatedBytesForCurrentThread() - before;

        Assert.Equal(0, allocated);
    }

    private static string ToPaddedBase64Url(byte[] bytes) =>
        Convert.ToBase64String(bytes).Replace('+', '-').Replace('/', '_');
}
