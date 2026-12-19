package cn.seedfire.kit.core.net;

import java.util.List;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class ForwardedIpResolverTest {

    @Test
    @DisplayName("非可信代理直连无视转发头，非法 remoteIp 统一返回 UNKNOWN 防日志注入")
    void ignoresHeadersFromUntrustedAndRejectsInvalidRemote() {
        ForwardedIpResolver resolver = new ForwardedIpResolver(List.of("127.0.0.1", "172.16.0.0/12"), true, true);

        assertThat(resolver.resolve("203.0.113.9", "1.1.1.1", "8.8.8.8")).isEqualTo("203.0.113.9");
        assertThat(resolver.resolve(null, "1.1.1.1", "8.8.8.8")).isEqualTo(ForwardedIpResolver.UNKNOWN);
        assertThat(resolver.resolve("forged\nlog-line", "1.1.1.1", "8.8.8.8")).isEqualTo(ForwardedIpResolver.UNKNOWN);
    }

    @Test
    @DisplayName("构造时忽略并记录非法可信代理配置条目，供启动期告警")
    void tracksInvalidTrustedProxyEntries() {
        ForwardedIpResolver resolver = new ForwardedIpResolver(
                List.of("127.0.0.1", "172.16.0.0/33", "bad-proxy", "  "), true, true);

        assertThat(resolver.invalidTrustedProxies()).containsExactly("172.16.0.0/33", "bad-proxy");
        assertThat(resolver.isTrustedProxy("127.0.0.1")).isTrue();
        assertThat(resolver.isTrustedProxy("172.16.0.5")).isFalse();
    }

    @Test
    @DisplayName("可信代理直连时优先取规范化后的 X-Real-IP，支持 CIDR 网段代理")
    void prefersXRealIpFromTrustedProxy() {
        ForwardedIpResolver resolver = new ForwardedIpResolver(List.of("127.0.0.1", "172.18.0.0/16"), true, true);

        assertThat(resolver.isTrustedProxy("172.18.0.5")).isTrue();
        assertThat(resolver.resolve("172.18.0.5", "198.51.100.20", "1.2.3.4")).isEqualTo("198.51.100.20");
        // X-Real-IP 非法时才回退 XFF
        assertThat(resolver.resolve("127.0.0.1", "not-an-ip", "9.9.9.9, 198.51.100.21, 127.0.0.1"))
                .isEqualTo("198.51.100.21");
    }

    @Test
    @DisplayName("开启 XFF 回退时从右向左跳过可信代理，全部跳均可信时退回对端 IP")
    void scansXffRightToLeftAndFallsBackWhenAllHopsTrusted() {
        ForwardedIpResolver resolver = new ForwardedIpResolver(List.of("127.0.0.1", "10.0.0.0/8"), false, true);

        String resolved = resolver.resolve("127.0.0.1", null, "1.1.1.1, 198.51.100.77, 10.0.0.2");
        assertThat(resolved).isEqualTo("198.51.100.77");

        // 所有 XFF 跳均在可信代理范围内时，退回规范化后的对端 IP
        String allTrusted = resolver.resolve("127.0.0.1", null, "10.0.0.1, 10.0.0.2");
        assertThat(allTrusted).isEqualTo("127.0.0.1");
    }

    @Test
    @DisplayName("关闭 XFF 回退且无合法 X-Real-IP 时退回规范化后的对端 IP")
    void fallsBackToRemoteWhenXffDisabled() {
        ForwardedIpResolver resolver = new ForwardedIpResolver(List.of("::1"), true, false);

        assertThat(resolver.resolve("::1", null, "198.51.100.99")).isEqualTo(IpAddresses.normalize("::1"));
    }
}
