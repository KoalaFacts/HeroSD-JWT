using HeroSdJwt.Cryptography;
using HeroSdJwt.Encoding;
using HeroSdJwt.Exceptions;
using HeroSdJwt.Internal;
using HeroSdJwt.Models;
using HeroSdJwt.Presentation;
using HeroSdJwt.Primitives;
using HeroSdJwt.Verification;
using System.Text.Json;
using Constants = HeroSdJwt.Primitives.Constants;
using ErrorCode = HeroSdJwt.Primitives.ErrorCode;

namespace HeroSdJwt.Serialization;

/// <summary>
/// AOT-compatible serializer, parser, and multi-signature verifier for RFC 9901 §8
/// SD-JWT JSON Serialization (Flattened and General formats).
/// </summary>
public static class SdJwtJsonSerializer
{
    private const int MAX_JSON_DEPTH = 16;

    /// <summary>
    /// Serializes an <see cref="SdJwtPresentation"/> to RFC 9901 §8.2 Flattened SD-JWT JSON format.
    /// </summary>
    public static string SerializeFlattened(
        SdJwtPresentation presentation,
        SdJwtJsonSerializationOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(presentation);
        var effectiveOptions = options ?? new SdJwtJsonSerializationOptions();
        effectiveOptions.Validate();

        var (protectedHeader, payload, signature) = SplitIssuerJwt(presentation.Jwt);
        ValidateDisclosureCount(presentation.SelectedDisclosures.Count, effectiveOptions.MaxDisclosures);

        var sigEntry = new SdJwtJsonSignature(
            protectedHeader,
            signature,
            presentation.SelectedDisclosures,
            presentation.KeyBindingJwt);
        var doc = new SdJwtJsonDocument(
            SdJwtJsonFormat.Flattened,
            payload,
            [sigEntry],
            presentation.SelectedDisclosures,
            presentation.KeyBindingJwt);

        return WriteDocument(doc, effectiveOptions);
    }

    /// <summary>
    /// Serializes a compact SD-JWT presentation (<c>JWT~d1~...~[kb_jwt]</c>) to Flattened JSON format.
    /// </summary>
    public static string SerializeFlattened(
        string compactPresentation,
        SdJwtJsonSerializationOptions? options = null)
    {
        var presentation = ParseCompactPresentation(compactPresentation);
        return SerializeFlattened(presentation, options);
    }

    /// <summary>
    /// Serializes an <see cref="SdJwtPresentation"/> to RFC 9901 §8.1 General SD-JWT JSON format.
    /// </summary>
    public static string SerializeGeneral(
        SdJwtPresentation presentation,
        SdJwtJsonSerializationOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(presentation);
        var effectiveOptions = options ?? new SdJwtJsonSerializationOptions();
        effectiveOptions.Validate();

        var (protectedHeader, payload, signature) = SplitIssuerJwt(presentation.Jwt);
        ValidateDisclosureCount(presentation.SelectedDisclosures.Count, effectiveOptions.MaxDisclosures);

        var sigEntry = new SdJwtJsonSignature(
            protectedHeader,
            signature,
            presentation.SelectedDisclosures,
            presentation.KeyBindingJwt);
        var doc = new SdJwtJsonDocument(
            SdJwtJsonFormat.General,
            payload,
            [sigEntry],
            presentation.SelectedDisclosures,
            presentation.KeyBindingJwt);

        return WriteDocument(doc, effectiveOptions);
    }

    /// <summary>
    /// Serializes a compact SD-JWT presentation to RFC 9901 §8.1 General JSON format.
    /// </summary>
    public static string SerializeGeneral(
        string compactPresentation,
        SdJwtJsonSerializationOptions? options = null)
    {
        var presentation = ParseCompactPresentation(compactPresentation);
        return SerializeGeneral(presentation, options);
    }

    /// <summary>
    /// Serializes an <see cref="SdJwtJsonDocument"/> to RFC 9901 §8.1 General JSON format.
    /// </summary>
    public static string SerializeGeneral(
        SdJwtJsonDocument document,
        SdJwtJsonSerializationOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(document);
        var effectiveOptions = options ?? new SdJwtJsonSerializationOptions();
        effectiveOptions.Validate();

        if (document.Signatures.Count > effectiveOptions.MaxSignatures)
        {
            throw new ArgumentException(
                $"Document contains {document.Signatures.Count} signatures, exceeding MaxSignatures ({effectiveOptions.MaxSignatures}).",
                nameof(document));
        }

        ValidateDisclosureCount(document.Disclosures.Count, effectiveOptions.MaxDisclosures);

        var generalDoc = document.Format == SdJwtJsonFormat.General
            ? document
            : new SdJwtJsonDocument(
                SdJwtJsonFormat.General,
                document.Payload,
                document.Signatures,
                document.Disclosures,
                document.KeyBindingJwt);

        return WriteDocument(generalDoc, effectiveOptions);
    }

    /// <summary>
    /// Creates an RFC 9901 §8.1 General multi-signature JSON document from a primary presentation
    /// and one or more additional signing key handles over the exact same payload.
    /// </summary>
    public static string CreateGeneral(
        SdJwtPresentation primaryPresentation,
        IEnumerable<SdJwtSigningKey> additionalSigningKeys,
        IReadOnlyList<string?>? additionalKeyIds = null,
        string? mediaType = null,
        SdJwtJsonSerializationOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(primaryPresentation);
        ArgumentNullException.ThrowIfNull(additionalSigningKeys);

        var effectiveOptions = options ?? new SdJwtJsonSerializationOptions();
        effectiveOptions.Validate();

        var (protectedHeader, payload, signature) = SplitIssuerJwt(primaryPresentation.Jwt);
        ValidateDisclosureCount(primaryPresentation.SelectedDisclosures.Count, effectiveOptions.MaxDisclosures);

        var signatures = new List<SdJwtJsonSignature>
        {
            new(protectedHeader, signature, primaryPresentation.SelectedDisclosures, primaryPresentation.KeyBindingJwt)
        };

        var index = 0;
        foreach (var key in additionalSigningKeys)
        {
            if (signatures.Count >= effectiveOptions.MaxSignatures)
            {
                throw new ArgumentException(
                    $"Signature count exceeds MaxSignatures ({effectiveOptions.MaxSignatures}).",
                    nameof(additionalSigningKeys));
            }

            ArgumentNullException.ThrowIfNull(key);
            var keyId = additionalKeyIds is not null && index < additionalKeyIds.Count
                ? additionalKeyIds[index]
                : null;
            var (extraProtected, extraSig) = JwtSigner.SignExistingPayload(payload, key, keyId, mediaType);
            signatures.Add(new SdJwtJsonSignature(extraProtected, extraSig));
            index++;
        }

        var doc = new SdJwtJsonDocument(
            SdJwtJsonFormat.General,
            payload,
            signatures,
            primaryPresentation.SelectedDisclosures,
            primaryPresentation.KeyBindingJwt);

        return WriteDocument(doc, effectiveOptions);
    }

    /// <summary>
    /// Returns a new <see cref="SdJwtJsonDocument"/> in General format with an additional signature
    /// computed over <paramref name="document"/>'s existing payload.
    /// </summary>
    public static SdJwtJsonDocument AddSignature(
        SdJwtJsonDocument document,
        SdJwtSigningKey signingKey,
        string? keyId = null,
        string? mediaType = null,
        SdJwtJsonSerializationOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(document);
        ArgumentNullException.ThrowIfNull(signingKey);

        var effectiveOptions = options ?? new SdJwtJsonSerializationOptions();
        effectiveOptions.Validate();

        if (document.Signatures.Count >= effectiveOptions.MaxSignatures)
        {
            throw new ArgumentException(
                $"Adding a signature would exceed MaxSignatures ({effectiveOptions.MaxSignatures}).",
                nameof(document));
        }

        var (extraProtected, extraSig) = JwtSigner.SignExistingPayload(document.Payload, signingKey, keyId, mediaType);
        var updatedSignatures = new List<SdJwtJsonSignature>(document.Signatures.Count + 1);
        foreach (var existing in document.Signatures)
        {
            updatedSignatures.Add(existing);
        }

        updatedSignatures.Add(new SdJwtJsonSignature(extraProtected, extraSig));

        return new SdJwtJsonDocument(
            SdJwtJsonFormat.General,
            document.Payload,
            updatedSignatures,
            document.Disclosures,
            document.KeyBindingJwt);
    }

    /// <summary>
    /// Strictly parses an RFC 9901 §8 SD-JWT JSON document string (Flattened or General).
    /// </summary>
    public static SdJwtJsonDocument Parse(
        string json,
        SdJwtJsonSerializationOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(json);
        var effectiveOptions = options ?? new SdJwtJsonSerializationOptions();
        effectiveOptions.Validate();

        if ((long)json.Length > effectiveOptions.MaxJsonBytes)
        {
            throw new SdJwtException(
                $"SD-JWT JSON document exceeds MaxJsonBytes ({effectiveOptions.MaxJsonBytes}).",
                ErrorCode.InvalidInput);
        }

        var utf8Bytes = System.Text.Encoding.UTF8.GetBytes(json);
        return Parse(utf8Bytes.AsSpan(), effectiveOptions);
    }

    /// <summary>
    /// Strictly parses an RFC 9901 §8 SD-JWT JSON document from UTF-8 bytes (Flattened or General).
    /// </summary>
    public static SdJwtJsonDocument Parse(
        ReadOnlySpan<byte> utf8Json,
        SdJwtJsonSerializationOptions? options = null)
    {
        var effectiveOptions = options ?? new SdJwtJsonSerializationOptions();
        effectiveOptions.Validate();

        if (utf8Json.IsEmpty)
        {
            throw new SdJwtException("SD-JWT JSON document cannot be empty.", ErrorCode.InvalidInput);
        }

        if (utf8Json.Length > effectiveOptions.MaxJsonBytes)
        {
            throw new SdJwtException(
                $"SD-JWT JSON document exceeds MaxJsonBytes ({effectiveOptions.MaxJsonBytes}).",
                ErrorCode.InvalidInput);
        }

        JsonDocument document;
        try
        {
            document = JsonDocument.Parse(utf8Json.ToArray(), new JsonDocumentOptions { MaxDepth = MAX_JSON_DEPTH });
        }
        catch (JsonException ex)
        {
            throw new SdJwtException("SD-JWT JSON document is not valid JSON.", ErrorCode.InvalidInput, ex);
        }

        using (document)
        {
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                throw new SdJwtException("SD-JWT JSON root must be a JSON object.", ErrorCode.InvalidInput);
            }

            if (JsonObjectMemberGuard.HasInvalidOrDuplicateNamesRecursively(root))
            {
                throw new SdJwtException("SD-JWT JSON document contains duplicate or invalid member names.", ErrorCode.InvalidInput);
            }

            // Reject misplaced top-level disclosures or kb_jwt (RFC 9901 §8 requires them inside 'header').
            if (root.TryGetProperty("disclosures", out _) || root.TryGetProperty("kb_jwt", out _))
            {
                throw new SdJwtException(
                    "SD-JWT 'disclosures' and 'kb_jwt' must appear inside the unprotected 'header' object, not at the top level.",
                    ErrorCode.InvalidInput);
            }

            if (!root.TryGetProperty("payload", out var payloadElement) || payloadElement.ValueKind != JsonValueKind.String)
            {
                throw new SdJwtException("SD-JWT JSON document is missing a valid string 'payload' member.", ErrorCode.InvalidInput);
            }

            var payload = payloadElement.GetString()!;
            if (string.IsNullOrEmpty(payload) ||
                payload.Contains('.') ||
                payload.Contains(Constants.COMBINED_FORMAT_SEPARATOR) ||
                !SignatureValidator.HasCanonicalBase64UrlEncoding(payload.AsSpan()))
            {
                throw new SdJwtException("SD-JWT JSON 'payload' must be a non-empty canonical base64url segment.", ErrorCode.InvalidInput);
            }

            var hasSignatures = root.TryGetProperty("signatures", out var signaturesElement);
            var hasProtected = root.TryGetProperty("protected", out _);
            var hasSignature = root.TryGetProperty("signature", out _);
            var hasHeader = root.TryGetProperty("header", out _);

            if (hasSignatures && (hasProtected || hasSignature || hasHeader))
            {
                throw new SdJwtException(
                    "SD-JWT JSON document must not mix General ('signatures') and Flattened ('protected'/'signature'/'header') members.",
                    ErrorCode.InvalidInput);
            }

            if (hasSignatures)
            {
                return ParseGeneral(payload, signaturesElement, effectiveOptions);
            }

            if (!hasProtected || !hasSignature)
            {
                throw new SdJwtException(
                    "SD-JWT JSON document must be either Flattened ('protected' and 'signature') or General ('signatures').",
                    ErrorCode.InvalidInput);
            }

            var flattenedSig = ParseSignatureObject(root, effectiveOptions, out var hasDisclosures, out var hasKbJwt);
            var disclosures = hasDisclosures ? flattenedSig.Disclosures! : [];
            var kbJwt = hasKbJwt ? flattenedSig.KeyBindingJwt : null;

            return new SdJwtJsonDocument(
                SdJwtJsonFormat.Flattened,
                payload,
                [flattenedSig],
                disclosures,
                kbJwt);
        }
    }

    /// <summary>
    /// Parses and verifies a single-signature SD-JWT JSON document (Flattened or 1-signature General).
    /// Throws <see cref="SdJwtException"/> on failure.
    /// </summary>
    public static async ValueTask<VerificationResult> VerifyAsync(
        string json,
        SdJwtVerifier verifier,
        SdJwtVerificationKey verificationKey,
        SdJwtJsonSerializationOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        var result = await TryVerifyAsync(json, verifier, verificationKey, options, cancellationToken)
            .ConfigureAwait(false);
        return ThrowIfInvalid(result);
    }

    /// <summary>
    /// Attempts to parse and verify a single-signature SD-JWT JSON document without throwing.
    /// Rejects multi-signature General documents unless the multi-key or key-resolver overload is used.
    /// </summary>
    public static async ValueTask<VerificationResult> TryVerifyAsync(
        string json,
        SdJwtVerifier verifier,
        SdJwtVerificationKey verificationKey,
        SdJwtJsonSerializationOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(json);
        ArgumentNullException.ThrowIfNull(verifier);
        ArgumentNullException.ThrowIfNull(verificationKey);
        verificationKey.ThrowIfDisposed();

        SdJwtJsonDocument doc;
        try
        {
            doc = Parse(json, options);
        }
        catch (SdJwtException ex)
        {
            return new VerificationResult(ex.ErrorCode, ex.Message);
        }

        if (doc.Signatures.Count != 1)
        {
            return new VerificationResult(
                ErrorCode.InvalidInput,
                "Multi-signature General SD-JWT JSON requires supplying one verification key per signature or a VerificationKeyResolver.");
        }

        return await verifier
            .TryVerifyPresentationAsync(doc.ToCompactPresentation(0), verificationKey, cancellationToken: cancellationToken)
            .ConfigureAwait(false);
    }

    /// <summary>
    /// Parses and verifies a Flattened or multi-signature General SD-JWT JSON document where every
    /// signature entry is verified against its corresponding key in <paramref name="signatureKeys"/>.
    /// Throws <see cref="SdJwtException"/> on failure.
    /// </summary>
    public static async ValueTask<VerificationResult> VerifyAsync(
        string json,
        SdJwtVerifier verifier,
        IReadOnlyList<SdJwtVerificationKey> signatureKeys,
        SdJwtJsonSerializationOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        var result = await TryVerifyAsync(json, verifier, signatureKeys, options, cancellationToken)
            .ConfigureAwait(false);
        return ThrowIfInvalid(result);
    }

    /// <summary>
    /// Attempts to parse and verify a Flattened or multi-signature General SD-JWT JSON document
    /// without throwing. Fails closed if any signature fails verification.
    /// </summary>
    public static async ValueTask<VerificationResult> TryVerifyAsync(
        string json,
        SdJwtVerifier verifier,
        IReadOnlyList<SdJwtVerificationKey> signatureKeys,
        SdJwtJsonSerializationOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(json);
        ArgumentNullException.ThrowIfNull(verifier);
        ArgumentNullException.ThrowIfNull(signatureKeys);

        SdJwtJsonDocument doc;
        try
        {
            doc = Parse(json, options);
        }
        catch (SdJwtException ex)
        {
            return new VerificationResult(ex.ErrorCode, ex.Message);
        }

        if (signatureKeys.Count != doc.Signatures.Count)
        {
            return new VerificationResult(
                ErrorCode.InvalidInput,
                $"Expected {doc.Signatures.Count} verification key(s) for {doc.Signatures.Count} signature(s), but received {signatureKeys.Count}.");
        }

        for (var i = 0; i < signatureKeys.Count; i++)
        {
            if (signatureKeys[i] is null)
            {
                return new VerificationResult(ErrorCode.InvalidInput, $"Verification key at index {i} is null.");
            }

            signatureKeys[i].ThrowIfDisposed();
        }

        // Verify primary signature + disclosures + claims + optional KB-JWT via core SdJwtVerifier.
        var primaryResult = await verifier
            .TryVerifyPresentationAsync(doc.ToCompactPresentation(0), signatureKeys[0], cancellationToken: cancellationToken)
            .ConfigureAwait(false);
        if (!primaryResult.IsValid)
        {
            return primaryResult;
        }

        // Verify every additional signature over the exact same payload.
        var sigValidator = new SignatureValidator();
        for (var i = 1; i < doc.Signatures.Count; i++)
        {
            try
            {
                var compactJwt = doc.Signatures[i].ToCompactJwt(doc.Payload);
                if (!sigValidator.VerifyJwtSignature(compactJwt.AsSpan(), signatureKeys[i]))
                {
                    return new VerificationResult(
                        ErrorCode.InvalidSignature,
                        $"Signature verification failed for signature index {i}.");
                }
            }
            catch (SdJwtException ex)
            {
                return new VerificationResult(ex.ErrorCode, ex.Message);
            }
        }

        return primaryResult;
    }

    /// <summary>
    /// Parses and verifies a Flattened or multi-signature General SD-JWT JSON document using a
    /// zero-allocation <see cref="VerificationKeyResolver"/> to resolve each signature's <c>kid</c>.
    /// Throws <see cref="SdJwtException"/> on failure.
    /// </summary>
    public static async ValueTask<VerificationResult> VerifyAsync(
        string json,
        SdJwtVerifier verifier,
        VerificationKeyResolver keyResolver,
        SdJwtJsonSerializationOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        var result = await TryVerifyAsync(json, verifier, keyResolver, options, cancellationToken)
            .ConfigureAwait(false);
        return ThrowIfInvalid(result);
    }

    /// <summary>
    /// Attempts to parse and verify a Flattened or multi-signature General SD-JWT JSON document
    /// using a <see cref="VerificationKeyResolver"/> without throwing.
    /// </summary>
    public static async ValueTask<VerificationResult> TryVerifyAsync(
        string json,
        SdJwtVerifier verifier,
        VerificationKeyResolver keyResolver,
        SdJwtJsonSerializationOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(json);
        ArgumentNullException.ThrowIfNull(verifier);
        ArgumentNullException.ThrowIfNull(keyResolver);

        SdJwtJsonDocument doc;
        try
        {
            doc = Parse(json, options);
        }
        catch (SdJwtException ex)
        {
            return new VerificationResult(ex.ErrorCode, ex.Message);
        }

        var resolvedKeys = new SdJwtVerificationKey[doc.Signatures.Count];
        for (var i = 0; i < doc.Signatures.Count; i++)
        {
            var resolved = ResolveKeyForProtectedHeader(doc.Signatures[i].Protected, keyResolver, out var error, out var errorCode);
            if (resolved is null)
            {
                return new VerificationResult(errorCode, $"Signature {i}: {error}");
            }

            resolvedKeys[i] = resolved;
        }

        return await TryVerifyAsync(json, verifier, resolvedKeys, options, cancellationToken)
            .ConfigureAwait(false);
    }

    private static SdJwtJsonDocument ParseGeneral(
        string payload,
        JsonElement signaturesElement,
        SdJwtJsonSerializationOptions options)
    {
        if (signaturesElement.ValueKind != JsonValueKind.Array)
        {
            throw new SdJwtException("General SD-JWT JSON 'signatures' member must be an array.", ErrorCode.InvalidInput);
        }

        var signatures = new List<SdJwtJsonSignature>();
        IReadOnlyList<string>? docDisclosures = null;
        string? docKbJwt = null;

        foreach (var entry in signaturesElement.EnumerateArray())
        {
            if (signatures.Count >= options.MaxSignatures)
            {
                throw new SdJwtException(
                    $"General SD-JWT JSON exceeds MaxSignatures ({options.MaxSignatures}).",
                    ErrorCode.InvalidInput);
            }

            if (entry.ValueKind != JsonValueKind.Object)
            {
                throw new SdJwtException("Each entry in 'signatures' must be a JSON object.", ErrorCode.InvalidInput);
            }

            var parsed = ParseSignatureObject(entry, options, out var hasDisclosures, out var hasKbJwt);
            if (hasDisclosures)
            {
                if (docDisclosures is not null)
                {
                    throw new SdJwtException(
                        "Multiple 'signatures' entries must not declare 'header.disclosures'.",
                        ErrorCode.InvalidInput);
                }

                docDisclosures = parsed.Disclosures;
            }

            if (hasKbJwt)
            {
                if (docKbJwt is not null)
                {
                    throw new SdJwtException(
                        "Multiple 'signatures' entries must not declare 'header.kb_jwt'.",
                        ErrorCode.InvalidInput);
                }

                docKbJwt = parsed.KeyBindingJwt;
            }

            signatures.Add(parsed);
        }

        if (signatures.Count == 0)
        {
            throw new SdJwtException("General SD-JWT JSON 'signatures' array cannot be empty.", ErrorCode.InvalidInput);
        }

        return new SdJwtJsonDocument(
            SdJwtJsonFormat.General,
            payload,
            signatures,
            docDisclosures ?? [],
            docKbJwt);
    }

    private static SdJwtJsonSignature ParseSignatureObject(
        JsonElement obj,
        SdJwtJsonSerializationOptions options,
        out bool hasDisclosures,
        out bool hasKbJwt)
    {
        hasDisclosures = false;
        hasKbJwt = false;

        if (!obj.TryGetProperty("protected", out var protectedElement) || protectedElement.ValueKind != JsonValueKind.String)
        {
            throw new SdJwtException("SD-JWT signature entry is missing a valid string 'protected' member.", ErrorCode.InvalidInput);
        }

        if (!obj.TryGetProperty("signature", out var signatureElement) || signatureElement.ValueKind != JsonValueKind.String)
        {
            throw new SdJwtException("SD-JWT signature entry is missing a valid string 'signature' member.", ErrorCode.InvalidInput);
        }

        List<string>? disclosures = null;
        string? kbJwt = null;

        if (obj.TryGetProperty("header", out var headerElement))
        {
            if (headerElement.ValueKind != JsonValueKind.Object)
            {
                throw new SdJwtException("SD-JWT signature 'header' member must be a JSON object.", ErrorCode.InvalidInput);
            }

            if (headerElement.TryGetProperty("disclosures", out var disclosuresElement))
            {
                hasDisclosures = true;
                if (disclosuresElement.ValueKind != JsonValueKind.Array)
                {
                    throw new SdJwtException("SD-JWT 'header.disclosures' must be a JSON array.", ErrorCode.InvalidInput);
                }

                disclosures = [];
                foreach (var item in disclosuresElement.EnumerateArray())
                {
                    if (disclosures.Count >= options.MaxDisclosures)
                    {
                        throw new SdJwtException(
                            $"SD-JWT JSON exceeds MaxDisclosures ({options.MaxDisclosures}).",
                            ErrorCode.InvalidInput);
                    }

                    if (item.ValueKind != JsonValueKind.String)
                    {
                        throw new SdJwtException("Each entry in 'header.disclosures' must be a string.", ErrorCode.InvalidInput);
                    }

                    disclosures.Add(item.GetString()!);
                }
            }

            if (headerElement.TryGetProperty("kb_jwt", out var kbElement))
            {
                hasKbJwt = true;
                if (kbElement.ValueKind != JsonValueKind.String)
                {
                    throw new SdJwtException("SD-JWT 'header.kb_jwt' must be a string.", ErrorCode.InvalidInput);
                }

                kbJwt = kbElement.GetString();
            }
        }

        try
        {
            return new SdJwtJsonSignature(
                protectedElement.GetString()!,
                signatureElement.GetString()!,
                disclosures,
                kbJwt);
        }
        catch (ArgumentException ex)
        {
            throw new SdJwtException(ex.Message, ErrorCode.InvalidInput, ex);
        }
    }

    private static string WriteDocument(SdJwtJsonDocument doc, SdJwtJsonSerializationOptions options)
    {
        using var buffer = PooledByteBufferWriter.Rent(512);
        using (var writer = new Utf8JsonWriter(buffer, new JsonWriterOptions
        {
            Indented = options.WriteIndented,
            MaxDepth = MAX_JSON_DEPTH
        }))
        {
            writer.WriteStartObject();
            writer.WriteString("payload", doc.Payload);

            if (doc.Format == SdJwtJsonFormat.Flattened)
            {
                WriteSignatureFields(writer, doc.Signatures[0], includeEmptyDisclosures: true);
            }
            else
            {
                writer.WritePropertyName("signatures");
                writer.WriteStartArray();
                for (var i = 0; i < doc.Signatures.Count; i++)
                {
                    writer.WriteStartObject();
                    WriteSignatureFields(writer, doc.Signatures[i], includeEmptyDisclosures: i == 0);
                    writer.WriteEndObject();
                }

                writer.WriteEndArray();
            }

            writer.WriteEndObject();
            writer.Flush();
        }

        if (buffer.WrittenSpan.Length > options.MaxJsonBytes)
        {
            throw new ArgumentException(
                $"Serialized SD-JWT JSON exceeds MaxJsonBytes ({options.MaxJsonBytes}).",
                nameof(options));
        }

        return System.Text.Encoding.UTF8.GetString(buffer.WrittenSpan);
    }

    private static void WriteSignatureFields(
        Utf8JsonWriter writer,
        SdJwtJsonSignature signature,
        bool includeEmptyDisclosures)
    {
        writer.WriteString("protected", signature.Protected);

        var hasDisclosures = signature.Disclosures is { Count: > 0 } || (includeEmptyDisclosures && signature.Disclosures is not null);
        var hasKbJwt = signature.KeyBindingJwt is not null;

        if (hasDisclosures || hasKbJwt)
        {
            writer.WritePropertyName("header");
            writer.WriteStartObject();

            if (hasDisclosures)
            {
                writer.WritePropertyName("disclosures");
                writer.WriteStartArray();
                foreach (var disclosure in signature.Disclosures!)
                {
                    writer.WriteStringValue(disclosure);
                }

                writer.WriteEndArray();
            }

            if (hasKbJwt)
            {
                writer.WriteString("kb_jwt", signature.KeyBindingJwt);
            }

            writer.WriteEndObject();
        }

        writer.WriteString("signature", signature.Signature);
    }

    private static (string ProtectedHeader, string Payload, string Signature) SplitIssuerJwt(string jwt)
    {
        if (!CompactJwtSplitter.TryFindSeparators(jwt.AsSpan(), out var firstDot, out var secondDot))
        {
            throw new ArgumentException("Issuer JWT must be a valid 3-part compact JWS.", nameof(jwt));
        }

        return (jwt[..firstDot], jwt[(firstDot + 1)..secondDot], jwt[(secondDot + 1)..]);
    }

    private static SdJwtPresentation ParseCompactPresentation(string compactPresentation)
    {
        ArgumentNullException.ThrowIfNull(compactPresentation);
        var firstTilde = compactPresentation.IndexOf(Constants.COMBINED_FORMAT_SEPARATOR);
        if (firstTilde < 0)
        {
            return new SdJwtPresentation(compactPresentation, [], keyBindingJwt: null);
        }

        var jwt = compactPresentation[..firstTilde];
        var parts = compactPresentation[(firstTilde + 1)..].Split(Constants.COMBINED_FORMAT_SEPARATOR);
        var disclosures = new List<string>();
        for (var i = 0; i < parts.Length - 1; i++)
        {
            disclosures.Add(parts[i]);
        }

        var kbJwt = parts[^1].Length > 0 ? parts[^1] : null;
        return new SdJwtPresentation(jwt, disclosures, kbJwt);
    }

    private static void ValidateDisclosureCount(int count, int maxDisclosures)
    {
        if (count > maxDisclosures)
        {
            throw new ArgumentException($"Disclosure count {count} exceeds MaxDisclosures ({maxDisclosures}).");
        }
    }

    private static SdJwtVerificationKey? ResolveKeyForProtectedHeader(
        string protectedHeaderBase64,
        VerificationKeyResolver keyResolver,
        out string error,
        out ErrorCode errorCode)
    {
        error = string.Empty;
        errorCode = ErrorCode.InvalidInput;

        byte[] headerBytes;
        try
        {
            headerBytes = Base64UrlEncoder.DecodeBytes(protectedHeaderBase64);
        }
        catch (Exception ex) when (ex is FormatException or ArgumentException)
        {
            error = "Protected header is not valid base64url.";
            return null;
        }

        Span<char> kidBuffer = stackalloc char[256];
        if (!JoseHeaderReader.TryParse(headerBytes, kidBuffer, out var kidLength, out var header) ||
            header.HasInvalidOrUnsupportedParameters)
        {
            error = "Protected header is invalid or contains unsupported parameters.";
            return null;
        }

        if (!header.HasKeyId)
        {
            error = "Protected header does not contain a 'kid' parameter.";
            errorCode = ErrorCode.KeyResolverMissing;
            return null;
        }

        if (header.KeyIdTooLong)
        {
            error = "Protected header 'kid' exceeds maximum length of 256 characters.";
            errorCode = ErrorCode.KeyIdTooLong;
            return null;
        }

        var kidSpan = kidBuffer[..kidLength];
        try
        {
            KeyIdGuard.EnsureValid(kidSpan);
            var resolved = keyResolver(kidSpan);
            if (resolved is null)
            {
#if NETSTANDARD
                error = $"Key resolver could not find key for kid '{kidSpan.ToString()}'.";
#else
                error = $"Key resolver could not find key for kid '{kidSpan}'.";
#endif
                errorCode = ErrorCode.KeyIdNotFound;
                return null;
            }

            return resolved;
        }
        catch (SdJwtException ex)
        {
            error = ex.Message;
            errorCode = ex.ErrorCode;
            return null;
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception)
        {
            error = "Key resolver failed while resolving the signing key.";
            errorCode = ErrorCode.KeyResolverFailed;
            return null;
        }
    }

    private static VerificationResult ThrowIfInvalid(VerificationResult result)
    {
        if (!result.IsValid)
        {
            var primaryError = result.Errors.Count > 0 ? result.Errors[0] : ErrorCode.InvalidInput;
            throw new SdJwtException(result.ErrorDetails ?? "SD-JWT JSON verification failed.", primaryError);
        }

        return result;
    }
}
