using System.Net;
using System.Net.Sockets;

namespace HeroSdJwt.AspNetCore.Verification.Jwks;

/// <summary>
/// Centralized SSRF, scheme, host allow-list, and IP-range guard for outbound JWKS
/// (and future Status List) fetches.
/// </summary>
internal static class JwksUriGuard
{
    public static void EnsureAllowedUri(Uri uri, JwksKeyResolverOptions options) =>
        EnsureAllowedUri(uri, options.RequireHttps, options.AllowPrivateNetworkAddresses, options.AllowedHosts);

    public static void EnsureAllowedUri(
        Uri uri,
        bool requireHttps,
        bool allowPrivateNetworkAddresses,
        IReadOnlyCollection<string>? allowedHosts)
    {
        if (!uri.IsAbsoluteUri)
        {
            throw new ArgumentException("URI must be absolute.", nameof(uri));
        }

        var isHttps = string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase);
        var isHttp = string.Equals(uri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase);

        if (requireHttps && !isHttps)
        {
            throw new ArgumentException("Only HTTPS URIs are permitted when RequireHttps is enabled.", nameof(uri));
        }

        if (!isHttps && !isHttp)
        {
            throw new ArgumentException("Only HTTP and HTTPS URI schemes are permitted.", nameof(uri));
        }

        if (!string.IsNullOrEmpty(uri.UserInfo))
        {
            throw new ArgumentException("URI must not contain userinfo credentials.", nameof(uri));
        }

        var host = uri.DnsSafeHost;
        if (string.IsNullOrWhiteSpace(host))
        {
            throw new ArgumentException("URI must specify a valid host.", nameof(uri));
        }

        if (allowedHosts is { Count: > 0 })
        {
            var matched = false;
            foreach (var allowed in allowedHosts)
            {
                if (string.Equals(allowed, host, StringComparison.OrdinalIgnoreCase))
                {
                    matched = true;
                    break;
                }
            }

            if (!matched)
            {
                throw new ArgumentException($"Host '{host}' is not in the configured AllowedHosts list.", nameof(uri));
            }
        }

        if (!allowPrivateNetworkAddresses)
        {
            if (IsBlockedHostName(host))
            {
                throw new ArgumentException($"Host '{host}' is not permitted when private network access is disabled.", nameof(uri));
            }

            if (IPAddress.TryParse(host, out var literalIp) && IsPrivateOrSpecialAddress(literalIp))
            {
                throw new ArgumentException($"IP address '{literalIp}' is not permitted when private network access is disabled.", nameof(uri));
            }
        }
    }

    public static bool IsBlockedHostName(string host)
    {
        if (string.Equals(host, "localhost", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return host.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase) ||
               host.EndsWith(".local", StringComparison.OrdinalIgnoreCase) ||
               host.EndsWith(".internal", StringComparison.OrdinalIgnoreCase);
    }

    public static bool IsPrivateOrSpecialAddress(IPAddress address)
    {
        if (address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
        }

        if (IPAddress.IsLoopback(address))
        {
            return true;
        }

        if (address.AddressFamily == AddressFamily.InterNetwork)
        {
            Span<byte> bytes = stackalloc byte[4];
            if (!address.TryWriteBytes(bytes, out _))
            {
                return true;
            }

            var b0 = bytes[0];
            var b1 = bytes[1];
            return b0 == 0 ||                          // 0.0.0.0/8 (unspecified / "this network")
                   b0 == 10 ||                         // 10.0.0.0/8 (RFC 1918)
                   b0 == 127 ||                        // 127.0.0.0/8 (loopback)
                   (b0 == 100 && b1 is >= 64 and <= 127) || // 100.64.0.0/10 (CGNAT / RFC 6598)
                   (b0 == 169 && b1 == 254) ||         // 169.254.0.0/16 (link-local / cloud metadata)
                   (b0 == 172 && b1 is >= 16 and <= 31) ||  // 172.16.0.0/12 (RFC 1918)
                   (b0 == 192 && b1 == 168) ||         // 192.168.0.0/16 (RFC 1918)
                   b0 >= 224;                          // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved/broadcast
        }

        if (address.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (address.Equals(IPAddress.IPv6Any) ||
                address.IsIPv6LinkLocal ||
                address.IsIPv6Multicast ||
                address.IsIPv6SiteLocal)
            {
                return true;
            }

            Span<byte> bytes = stackalloc byte[16];
            if (!address.TryWriteBytes(bytes, out _))
            {
                return true;
            }

            // fc00::/7 (Unique Local Addresses)
            if ((bytes[0] & 0xFE) == 0xFC)
            {
                return true;
            }

            // 2001:db8::/32 (Documentation prefix)
            if (bytes[0] == 0x20 && bytes[1] == 0x01 && bytes[2] == 0x0D && bytes[3] == 0xB8)
            {
                return true;
            }

            return false;
        }

        // Fail closed on unexpected address families.
        return true;
    }

    public static async ValueTask<Stream> ConnectPublicOnlyAsync(
        SocketsHttpConnectionContext context,
        CancellationToken cancellationToken)
    {
        var host = context.DnsEndPoint.Host;
        if (IsBlockedHostName(host))
        {
            throw new HttpRequestException($"Blocked JWKS connection to non-public host '{host}'.");
        }

        var addresses = IPAddress.TryParse(host, out var literalIp)
            ? [literalIp]
            : await Dns.GetHostAddressesAsync(host, cancellationToken).ConfigureAwait(false);

        foreach (var address in addresses)
        {
            if (IsPrivateOrSpecialAddress(address))
            {
                throw new HttpRequestException($"Blocked JWKS connection to non-public IP address '{address}'.");
            }
        }

        if (addresses.Length == 0)
        {
            throw new HttpRequestException($"DNS resolution returned no addresses for '{host}'.");
        }

        var socket = new Socket(addresses[0].AddressFamily, SocketType.Stream, ProtocolType.Tcp)
        {
            NoDelay = true
        };

        try
        {
            await socket.ConnectAsync(addresses[0], context.DnsEndPoint.Port, cancellationToken).ConfigureAwait(false);
            return new NetworkStream(socket, ownsSocket: true);
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }
}
