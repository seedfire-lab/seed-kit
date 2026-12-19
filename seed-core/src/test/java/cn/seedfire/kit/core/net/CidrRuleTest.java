package cn.seedfire.kit.core.net;

import java.net.InetAddress;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class CidrRuleTest {

    @Test
    @DisplayName("IPv4 单 IP 与 CIDR 掩码按位精准匹配")
    void matchesIpv4SingleAndCidr() {
        CidrRule single = CidrRule.parse("192.168.1.10");
        assertThat(single.prefixBits()).isEqualTo(32);
        assertThat(single.matches("192.168.1.10")).isTrue();
        assertThat(single.matches("192.168.1.11")).isFalse();

        CidrRule subnet = CidrRule.parse("172.16.0.0/12");
        assertThat(subnet.matches("172.16.0.1")).isTrue();
        assertThat(subnet.matches("172.31.255.254")).isTrue();
        assertThat(subnet.matches("172.32.0.1")).isFalse();
        assertThat(subnet.matches("172.15.255.255")).isFalse();

        // /0 匹配全部 IPv4，不匹配 IPv6
        CidrRule allV4 = CidrRule.parse("0.0.0.0/0");
        assertThat(allV4.matches("8.8.8.8")).isTrue();
        assertThat(allV4.matches("::1")).isFalse();
    }

    @Test
    @DisplayName("IPv6 单 IP、非字节对齐 CIDR 及 byte[] 跨地址族匹配")
    void matchesIpv6AndRawBytes() {
        CidrRule v6 = CidrRule.parse("2001:db8::/32");
        assertThat(v6.matches("2001:0db8:0:0:0:0:0:1")).isTrue();
        assertThat(v6.matches("2001:db8:ffff::1")).isTrue();
        assertThat(v6.matches("2001:db9::1")).isFalse();
        assertThat(v6.matches("127.0.0.1")).isFalse();

        InetAddress v4Addr = IpAddresses.parse("127.0.0.1");
        InetAddress v6Addr = IpAddresses.parse("2001:db8::1");
        assertThat(v6.matches(v6Addr.getAddress())).isTrue();
        assertThat(v6.matches(v4Addr.getAddress())).isFalse();
        assertThat(v6.matches((byte[]) null)).isFalse();

        CidrRule nonByteAligned = CidrRule.parse("10.0.0.0/21");
        assertThat(nonByteAligned.matches("10.0.7.255")).isTrue();
        assertThat(nonByteAligned.matches("10.0.8.0")).isFalse();
    }

    @Test
    @DisplayName("解析时自动清零主机位，等价 CIDR 具有相同的 canonical / equals / hashCode")
    void normalizesHostBitsForCanonicalEqualsAndHashCode() {
        CidrRule withHostBits = CidrRule.parse("192.168.1.10/24");
        CidrRule normalized = CidrRule.parse("192.168.1.0/24");

        assertThat(withHostBits.canonical()).isEqualTo("192.168.1.0/24");
        assertThat(withHostBits).isEqualTo(normalized);
        assertThat(withHostBits.hashCode()).isEqualTo(normalized.hashCode());

        CidrRule nonByteA = CidrRule.parse("10.0.5.99/21");
        CidrRule nonByteB = CidrRule.parse("10.0.0.0/21");
        assertThat(nonByteA.canonical()).isEqualTo("10.0.0.0/21");
        assertThat(nonByteA).isEqualTo(nonByteB);

        CidrRule v6A = CidrRule.parse("2001:db8:abcd::1/32");
        CidrRule v6B = CidrRule.parse("2001:db8::/32");
        assertThat(v6A).isEqualTo(v6B);
        assertThat(v6A.hashCode()).isEqualTo(v6B.hashCode());
    }

    @Test
    @DisplayName("非法 CIDR 格式时 tryParse 返回 null，parse 抛 IllegalArgumentException")
    void rejectsInvalidCidr() {
        assertThat(CidrRule.tryParse(null)).isNull();
        assertThat(CidrRule.tryParse("")).isNull();
        assertThat(CidrRule.tryParse("10.0.0.1/33")).isNull();
        assertThat(CidrRule.tryParse("10.0.0.1/-1")).isNull();
        assertThat(CidrRule.tryParse("2001:db8::/129")).isNull();
        assertThat(CidrRule.tryParse("not-an-ip/24")).isNull();
        assertThat(CidrRule.tryParse("10.0.0.1/")).isNull();

        assertThatThrownBy(() -> CidrRule.parse("10.0.0.1/33"))
                .isInstanceOf(IllegalArgumentException.class);
    }
}
