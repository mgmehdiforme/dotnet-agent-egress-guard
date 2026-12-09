using System.Net;

namespace EgressGuard.Tests;

public class IpRangesTests
{
    [Theory]
    [InlineData("8.8.8.8")]
    [InlineData("93.184.216.34")]
    [InlineData("1.1.1.1")]
    [InlineData("100.63.255.255")]
    [InlineData("100.128.0.0")]
    [InlineData("172.15.255.255")]
    [InlineData("172.32.0.0")]
    [InlineData("169.253.255.255")]
    [InlineData("198.17.255.255")]
    [InlineData("198.20.0.0")]
    [InlineData("223.255.255.255")]
    [InlineData("2606:4700:4700::1111")]
    [InlineData("2a00:1450:4001:81b::200e")]
    [InlineData("::ffff:8.8.8.8")]
    [InlineData("64:ff9b::808:808")]
    public void Public_addresses_are_public(string address) =>
        Assert.Equal(IpKind.Public, IpRanges.Classify(IPAddress.Parse(address)));

    [Theory]
    [InlineData("127.0.0.1", IpKind.Loopback)]
    [InlineData("127.255.255.254", IpKind.Loopback)]
    [InlineData("::1", IpKind.Loopback)]
    [InlineData("10.0.0.5", IpKind.Private)]
    [InlineData("172.16.0.1", IpKind.Private)]
    [InlineData("172.31.255.255", IpKind.Private)]
    [InlineData("192.168.1.1", IpKind.Private)]
    [InlineData("169.254.1.1", IpKind.LinkLocal)]
    [InlineData("169.254.169.253", IpKind.LinkLocal)]
    [InlineData("fe80::1", IpKind.LinkLocal)]
    [InlineData("febf::1", IpKind.LinkLocal)]
    [InlineData("100.64.0.1", IpKind.SharedAddressSpace)]
    [InlineData("100.127.255.255", IpKind.SharedAddressSpace)]
    [InlineData("fc00::1", IpKind.UniqueLocal)]
    [InlineData("fd00:ec3::254", IpKind.UniqueLocal)]
    [InlineData("fd20:ce::253", IpKind.UniqueLocal)]
    [InlineData("3fff::1", IpKind.Documentation)]
    [InlineData("100.100.100.201", IpKind.SharedAddressSpace)]
    [InlineData("0.0.0.0", IpKind.Unspecified)]
    [InlineData("0.1.2.3", IpKind.Unspecified)]
    [InlineData("::", IpKind.Unspecified)]
    [InlineData("224.0.0.1", IpKind.Multicast)]
    [InlineData("ff02::1", IpKind.Multicast)]
    [InlineData("192.0.2.1", IpKind.Documentation)]
    [InlineData("198.51.100.7", IpKind.Documentation)]
    [InlineData("203.0.113.9", IpKind.Documentation)]
    [InlineData("2001:db8::1", IpKind.Documentation)]
    [InlineData("240.0.0.1", IpKind.Reserved)]
    [InlineData("255.255.255.255", IpKind.Reserved)]
    [InlineData("192.0.0.8", IpKind.Reserved)]
    [InlineData("198.18.0.1", IpKind.Reserved)]
    [InlineData("198.19.255.255", IpKind.Reserved)]
    [InlineData("fec0::1", IpKind.Reserved)]
    [InlineData("100::1", IpKind.Reserved)]
    [InlineData("::7f00:1", IpKind.Reserved)]
    [InlineData("4000::1", IpKind.Reserved)]
    [InlineData("64:ff9b:1::a00:5", IpKind.Nat64Local)]
    [InlineData("2002:a00:5::1", IpKind.Transition)]
    [InlineData("2001:0:a00:5::1", IpKind.Transition)]
    public void Internal_and_special_ranges_are_classified(string address, IpKind expected) =>
        Assert.Equal(expected, IpRanges.Classify(IPAddress.Parse(address)));

    [Theory]
    [InlineData("::ffff:127.0.0.1", IpKind.Loopback)]
    [InlineData("::ffff:10.0.0.5", IpKind.Private)]
    [InlineData("::ffff:169.254.169.254", IpKind.CloudMetadata)]
    [InlineData("64:ff9b::a9fe:a9fe", IpKind.CloudMetadata)]
    [InlineData("::ffff:168.63.129.16", IpKind.CloudMetadata)]
    [InlineData("64:ff9b::7f00:1", IpKind.Loopback)]
    [InlineData("64:ff9b::a00:5", IpKind.Private)]
    public void An_ipv4_address_wrapped_in_ipv6_is_classified_as_the_ipv4_address(string address, IpKind expected) =>
        Assert.Equal(expected, IpRanges.Classify(IPAddress.Parse(address)));

    [Theory]
    [InlineData("169.254.169.254")]   // AWS, GCP, Azure IMDS
    [InlineData("169.254.170.2")]     // AWS ECS task credentials
    [InlineData("fd00:ec2::254")]     // AWS IMDS over IPv6
    [InlineData("fd00:ec2::123")]     // AWS time service, same prefix
    [InlineData("fd20:ce::254")]      // GCP metadata over IPv6
    [InlineData("100.100.100.200")]   // Alibaba Cloud
    [InlineData("168.63.129.16")]     // Azure WireServer, in public address space
    public void Cloud_metadata_endpoints_have_their_own_kind_wherever_they_sit(string address)
    {
        var kind = IpRanges.Classify(IPAddress.Parse(address));
        Assert.Equal(IpKind.CloudMetadata, kind);
        Assert.False(IpRanges.IsInternalKind(kind));
    }

    [Fact]
    public void Link_local_is_never_an_internal_kind_so_AllowInternal_cannot_reach_metadata()
    {
        Assert.False(IpRanges.IsInternalKind(IpKind.LinkLocal));
        Assert.False(IpRanges.IsInternalKind(IpKind.Nat64Local));
        Assert.False(IpRanges.IsInternalKind(IpKind.CloudMetadata));
        Assert.True(IpRanges.IsInternalKind(IpKind.Private));
        Assert.True(IpRanges.IsInternalKind(IpKind.Loopback));
    }
}
