using System.Net;
using System.Net.Sockets;

namespace EgressGuard;

/// <summary>What kind of network an address belongs to. Only <see cref="Public"/> is reachable by default.</summary>
public enum IpKind
{
    Public,
    Loopback,
    Private,
    LinkLocal,
    SharedAddressSpace,
    UniqueLocal,
    Unspecified,
    Multicast,
    Documentation,
    Nat64Local,
    CloudMetadata,
    Transition,
    Reserved,
}

/// <summary>
/// Classifies an IP address against the IANA special-purpose registries (IPv4 and IPv6).
/// The rule is "public unless proven otherwise" turned around: anything that is not plain
/// global unicast is treated as internal.
/// </summary>
public static class IpRanges
{
    public static bool IsPublic(IPAddress address) => Classify(address) == IpKind.Public;

    public static IpKind Classify(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);

        if (address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
        }

        Span<byte> b = stackalloc byte[16];
        if (!address.TryWriteBytes(b, out var length))
        {
            return IpKind.Reserved;
        }

        return address.AddressFamily switch
        {
            AddressFamily.InterNetwork when length == 4 => ClassifyV4(b[0], b[1], b[2], b[3]),
            AddressFamily.InterNetworkV6 when length == 16 => ClassifyV6(b),
            _ => IpKind.Reserved,
        };
    }

    /// <summary>Kinds an <c>AllowInternal</c> rule may reach. Link-local and known cloud metadata endpoints are never in this set.</summary>
    public static bool IsInternalKind(IpKind kind) =>
        kind is IpKind.Private or IpKind.Loopback or IpKind.UniqueLocal or IpKind.SharedAddressSpace;

    public static string Describe(IpKind kind) => kind switch
    {
        IpKind.Public => "public",
        IpKind.Loopback => "loopback",
        IpKind.Private => "private network",
        IpKind.LinkLocal => "link-local (cloud metadata range)",
        IpKind.SharedAddressSpace => "carrier-grade NAT",
        IpKind.UniqueLocal => "IPv6 unique local",
        IpKind.Unspecified => "unspecified address",
        IpKind.Multicast => "multicast",
        IpKind.Documentation => "documentation range",
        IpKind.Nat64Local => "NAT64 local-use prefix",
        IpKind.CloudMetadata => "cloud metadata endpoint",
        IpKind.Transition => "IPv6 transition prefix",
        _ => "reserved range",
    };

    /// <summary>
    /// Platform endpoints that hand out credentials or instance data and are only reachable from inside a cloud VM.
    /// Some sit outside link-local space, so they get their own kind and are never reachable, not even for AllowInternal hosts.
    /// </summary>
    private static bool IsCloudMetadataV4(byte b0, byte b1, byte b2, byte b3) =>
        (b0, b1, b2, b3) is (169, 254, 169, 254)   // AWS, GCP, Azure, DigitalOcean, OpenStack IMDS
            or (169, 254, 170, 2)                  // AWS ECS task credentials
            or (100, 100, 100, 200)                // Alibaba Cloud metadata
            or (168, 63, 129, 16);                 // Azure WireServer (in public address space)

    private static IpKind ClassifyV4(byte b0, byte b1, byte b2, byte b3) => IsCloudMetadataV4(b0, b1, b2, b3) ? IpKind.CloudMetadata : (b0, b1, b2) switch
    {
        (0, _, _) => IpKind.Unspecified,                       // 0.0.0.0/8 "this network"
        (10, _, _) => IpKind.Private,                          // 10.0.0.0/8
        (100, >= 64 and <= 127, _) => IpKind.SharedAddressSpace, // 100.64.0.0/10
        (127, _, _) => IpKind.Loopback,                        // 127.0.0.0/8
        (169, 254, _) => IpKind.LinkLocal,                     // 169.254.0.0/16
        (172, >= 16 and <= 31, _) => IpKind.Private,           // 172.16.0.0/12
        (192, 0, 0) => IpKind.Reserved,                        // 192.0.0.0/24 IETF protocol assignments
        (192, 0, 2) => IpKind.Documentation,                   // TEST-NET-1
        (192, 88, 99) => IpKind.Reserved,                      // 6to4 relay anycast (deprecated)
        (192, 168, _) => IpKind.Private,                       // 192.168.0.0/16
        (198, 18 or 19, _) => IpKind.Reserved,                 // 198.18.0.0/15 benchmarking
        (198, 51, 100) => IpKind.Documentation,                // TEST-NET-2
        (203, 0, 113) => IpKind.Documentation,                 // TEST-NET-3
        ( >= 224 and <= 239, _, _) => IpKind.Multicast,        // 224.0.0.0/4
        ( >= 240, _, _) => IpKind.Reserved,                    // 240.0.0.0/4 and broadcast
        _ => IpKind.Public,
    };

    private static IpKind ClassifyV6(ReadOnlySpan<byte> b)
    {
        var firstTwelveZero = b[..12].IndexOfAnyExcept((byte)0) < 0;
        if (firstTwelveZero)
        {
            if (b[12] == 0 && b[13] == 0 && b[14] == 0)
            {
                if (b[15] == 0)
                {
                    return IpKind.Unspecified;                 // ::
                }

                if (b[15] == 1)
                {
                    return IpKind.Loopback;                    // ::1
                }
            }

            return IpKind.Reserved;                            // ::/96 IPv4-compatible (deprecated)
        }

        if (b[0] == 0x00 && b[1] == 0x64 && b[2] == 0xFF && b[3] == 0x9B)
        {
            if (b[4..12].IndexOfAnyExcept((byte)0) < 0)
            {
                // 64:ff9b::/96 well-known NAT64 prefix: the last 4 bytes are the IPv4 target.
                return ClassifyV4(b[12], b[13], b[14], b[15]);
            }

            if (b[4] == 0x00 && b[5] == 0x01)
            {
                return IpKind.Nat64Local;                      // 64:ff9b:1::/48 local-use NAT64
            }

            return IpKind.Reserved;
        }

        if (b[0] == 0x01 && b[1] == 0x00 && b[2..8].IndexOfAnyExcept((byte)0) < 0)
        {
            return IpKind.Reserved;                            // 100::/64 discard-only
        }

        if (b[0] == 0x20 && b[1] == 0x01)
        {
            if (b[2] <= 0x01)
            {
                return IpKind.Transition;                      // 2001::/23 (Teredo 2001::/32 and friends)
            }

            if (b[2] == 0x0D && b[3] == 0xB8)
            {
                return IpKind.Documentation;                   // 2001:db8::/32
            }
        }

        if (b[0] == 0x20 && b[1] == 0x02)
        {
            return IpKind.Transition;                          // 2002::/16 6to4 (embeds an IPv4 address)
        }

        if (b[0] == 0xFD && b[1] == 0x00 && b[2] == 0x0E && b[3] == 0xC2)
        {
            return IpKind.CloudMetadata;                       // fd00:ec2::/32 AWS IMDS and time service over IPv6
        }

        if (b[0] == 0xFD && b[1] == 0x20 && b[2] == 0x00 && b[3] == 0xCE && b[4..14].IndexOfAnyExcept((byte)0) < 0 && b[14] == 0x02 && b[15] == 0x54)
        {
            return IpKind.CloudMetadata;                       // fd20:ce::254 GCP metadata over IPv6 ("254" is hex: 0x0254)
        }

        if (b[0] == 0x3F && b[1] == 0xFF && (b[2] & 0xF0) == 0x00)
        {
            return IpKind.Documentation;                       // 3fff::/20
        }

        if ((b[0] & 0xFE) == 0xFC)
        {
            return IpKind.UniqueLocal;                         // fc00::/7
        }

        if (b[0] == 0xFE && (b[1] & 0xC0) == 0x80)
        {
            return IpKind.LinkLocal;                           // fe80::/10
        }

        if (b[0] == 0xFF)
        {
            return IpKind.Multicast;                           // ff00::/8
        }

        // Only 2000::/3 is global unicast. Everything else (including fec0::/10 site-local) is reserved.
        return (b[0] & 0xE0) == 0x20 ? IpKind.Public : IpKind.Reserved;
    }
}
