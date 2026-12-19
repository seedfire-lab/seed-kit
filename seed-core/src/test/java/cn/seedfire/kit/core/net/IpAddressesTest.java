package cn.seedfire.kit.core.net;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class IpAddressesTest {

    @Test
    @DisplayName("isValidLiteral 正确校验 IPv4 与 IPv6 字面量且拒绝域名或带端口字符串")
    void isValidLiteralChecksIpv4AndIpv6() {
        assertThat(IpAddresses.isValidLiteral("127.0.0.1")).isTrue();
        assertThat(IpAddresses.isValidLiteral("0.0.0.0")).isTrue();
        assertThat(IpAddresses.isValidLiteral("255.255.255.255")).isTrue();
        assertThat(IpAddresses.isValidLiteral("::1")).isTrue();
        assertThat(IpAddresses.isValidLiteral("::ffff:192.0.2.128")).isTrue();
        assertThat(IpAddresses.isValidLiteral("2001:0db8:0:0:0:0:0:1")).isTrue();
        assertThat(IpAddresses.isValidLiteral("2001:db8::1")).isTrue();

        assertThat(IpAddresses.isValidLiteral(null)).isFalse();
        assertThat(IpAddresses.isValidLiteral("")).isFalse();
        assertThat(IpAddresses.isValidLiteral("   ")).isFalse();
        assertThat(IpAddresses.isValidLiteral("256.1.1.1")).isFalse();
        assertThat(IpAddresses.isValidLiteral("127.0.0.1:8080")).isFalse();
        assertThat(IpAddresses.isValidLiteral("localhost")).isFalse();
        assertThat(IpAddresses.isValidLiteral("example.com")).isFalse();
        assertThat(IpAddresses.isValidLiteral("2001:db8:::1")).isFalse();
    }

    @Test
    @DisplayName("normalize 将同一 IPv6 的不同写法归一化为相同标准形式")
    void normalizeCanonicalizesIpv6() {
        assertThat(IpAddresses.normalize("  10.0.0.1  ")).isEqualTo("10.0.0.1");
        String expanded = IpAddresses.normalize("2001:0db8:0:0:0:0:0:1");
        String compressed = IpAddresses.normalize("2001:db8::1");
        assertThat(expanded).isNotNull().isEqualTo(compressed);

        assertThat(IpAddresses.normalize("invalid-host")).isNull();
        assertThat(IpAddresses.normalize(null)).isNull();
    }

    @Test
    @DisplayName("parse 仅解析合法字面量，非法值返回 null")
    void parseReturnsInetAddressOrNull() {
        assertThat(IpAddresses.parse("192.168.1.10")).isNotNull();
        assertThat(IpAddresses.parse("::1")).isNotNull();
        assertThat(IpAddresses.parse("seedfire.cn")).isNull();
    }
}
