#if !NETSTANDARD
using System.Diagnostics;
using System.Diagnostics.Metrics;
#endif
using ErrorCode = HeroSdJwt.Primitives.ErrorCode;

namespace HeroSdJwt.Diagnostics;

/// <summary>
/// Zero-dependency BCL observability entry point exposing the <c>Meter</c> and
/// <c>ActivitySource</c> names used by HeroSD-JWT (OpenTelemetry compatible).
/// </summary>
/// <remarks>
/// On <c>.NET Standard 2.0/2.1</c> the recording hooks compile to no-ops with zero added dependencies.
/// On <c>.NET 8+</c>, timestamps and activities are skipped completely when no listeners are attached.
/// </remarks>
public static class SdJwtTelemetry
{
    /// <summary>
    /// The <c>System.Diagnostics.Metrics.Meter</c> name emitted by HeroSD-JWT (<c>"HeroSdJwt"</c>).
    /// </summary>
    public const string METER_NAME = "HeroSdJwt";

    /// <summary>
    /// The <c>System.Diagnostics.ActivitySource</c> name emitted by HeroSD-JWT (<c>"HeroSdJwt"</c>).
    /// </summary>
    public const string ACTIVITY_SOURCE_NAME = "HeroSdJwt";

#if !NETSTANDARD
    /// <summary>
    /// Gets the shared <see cref="System.Diagnostics.Metrics.Meter"/> instance for HeroSD-JWT metrics.
    /// </summary>
    public static Meter Meter { get; } = new(METER_NAME);

    /// <summary>
    /// Gets the shared <see cref="System.Diagnostics.ActivitySource"/> instance for HeroSD-JWT tracing.
    /// </summary>
    public static ActivitySource ActivitySource { get; } = new(ACTIVITY_SOURCE_NAME);

    private static readonly Counter<long> _verificationTotal = Meter.CreateCounter<long>(
        "herosdjwt.verification.total",
        unit: "{verifications}",
        description: "Total SD-JWT verification attempts.");

    private static readonly Histogram<double> _verificationDurationMs = Meter.CreateHistogram<double>(
        "herosdjwt.verification.duration",
        unit: "ms",
        description: "Duration of SD-JWT verification operations in milliseconds.");

    private static readonly Counter<long> _jwksCacheLookups = Meter.CreateCounter<long>(
        "herosdjwt.jwks.cache",
        unit: "{lookups}",
        description: "JWKS cache lookups by outcome.");

    private static readonly Counter<long> _statusListCacheLookups = Meter.CreateCounter<long>(
        "herosdjwt.statuslist.cache",
        unit: "{lookups}",
        description: "Token Status List HTTP cache lookups by outcome.");

    private static readonly Counter<long> _statusListChecks = Meter.CreateCounter<long>(
        "herosdjwt.statuslist.checks",
        unit: "{checks}",
        description: "Token Status List verification outcomes.");

    private static readonly Counter<long> _x5cValidations = Meter.CreateCounter<long>(
        "herosdjwt.x5c.validations",
        unit: "{validations}",
        description: "JOSE x5c certificate chain validation outcomes.");

    internal static bool HasVerificationListeners =>
        _verificationTotal.Enabled || _verificationDurationMs.Enabled;

    internal static long StartTimestamp() =>
        HasVerificationListeners ? Stopwatch.GetTimestamp() : 0;

    internal static Activity? StartActivity(string name) =>
        ActivitySource.HasListeners() ? ActivitySource.StartActivity(name, ActivityKind.Internal) : null;

    internal static void RecordVerification(
        string kind,
        long startTimestamp,
        bool isValid,
        ErrorCode? primaryError = null)
    {
        if (!HasVerificationListeners)
        {
            return;
        }

        var tags = new TagList
        {
            { "kind", kind },
            { "result", isValid ? "valid" : "invalid" }
        };

        if (!isValid && primaryError.HasValue)
        {
            tags.Add("error", primaryError.Value.ToString());
        }

        if (_verificationTotal.Enabled)
        {
            _verificationTotal.Add(1, tags);
        }

        if (_verificationDurationMs.Enabled && startTimestamp != 0)
        {
            _verificationDurationMs.Record(Stopwatch.GetElapsedTime(startTimestamp).TotalMilliseconds, tags);
        }
    }

    internal static void RecordJwksCache(string outcome)
    {
        if (_jwksCacheLookups.Enabled)
        {
            _jwksCacheLookups.Add(1, new KeyValuePair<string, object?>("outcome", outcome));
        }
    }

    internal static void RecordStatusListCache(string outcome)
    {
        if (_statusListCacheLookups.Enabled)
        {
            _statusListCacheLookups.Add(1, new KeyValuePair<string, object?>("outcome", outcome));
        }
    }

    internal static void RecordStatusListCheck(string status)
    {
        if (_statusListChecks.Enabled)
        {
            _statusListChecks.Add(1, new KeyValuePair<string, object?>("status", status));
        }
    }

    internal static void RecordX5cValidation(bool isValid)
    {
        if (_x5cValidations.Enabled)
        {
            _x5cValidations.Add(1, new KeyValuePair<string, object?>("result", isValid ? "valid" : "invalid"));
        }
    }
#else
    internal static long StartTimestamp() => 0;

    internal static void RecordVerification(
        string kind,
        long startTimestamp,
        bool isValid,
        ErrorCode? primaryError = null)
    {
        _ = kind;
        _ = startTimestamp;
        _ = isValid;
        _ = primaryError;
    }

    internal static void RecordJwksCache(string outcome) => _ = outcome;

    internal static void RecordStatusListCache(string outcome) => _ = outcome;

    internal static void RecordStatusListCheck(string status) => _ = status;

    internal static void RecordX5cValidation(bool isValid) => _ = isValid;
#endif
}
