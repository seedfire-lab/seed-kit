package cn.seedfire.kit.core.net;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.regex.Pattern;

/**
 * 纯 JDK IPv4 / IPv6 字面量校验、解析与规范化工具。
 *
 * <p>在调用 {@link InetAddress#getByName(String)} 之前严格校验字符集与格式，
 * 确保绝不触发任何 DNS 网络解析，适用于网关安全校验、日志 {@code clientIp} 归一化与 IP ACL 匹配。
 */
public final class IpAddresses {

    private static final Pattern IPV4_PATTERN = Pattern.compile(
            "^((25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)\\.){3}(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)$");    // 严格 IPv4 校验正则
    private static final Pattern IPV6_CHARSET = Pattern.compile("^[0-9a-fA-F:.]+$");                     // IPv6 合法字符集（防 DNS 解析）

    private IpAddresses() {
    }

    /**
     * 校验是否为合法的 IPv4 或 IPv6 字面量（绝不触发 DNS 解析）。
     *
     * <p>支持 {@code ::1}、{@code ::ffff:1.2.3.4} 等冒号位于首字符的压缩 IPv6 写法。
     */
    public static boolean isValidLiteral(String candidate) {
        if (candidate == null || candidate.isBlank()) {
            return false;
        }
        var trimmedIp = candidate.trim();
        if (IPV4_PATTERN.matcher(trimmedIp).matches()) {
            return true;
        }
        return isCandidateIpv6(trimmedIp) && resolveWithoutDns(trimmedIp) != null;
    }

    /**
     * 校验并规范化 IP 字面量，避免同一 IPv6 地址的不同写法（如 {@code 2001:0db8:0:0:0:0:0:1} 与 {@code 2001:db8::1}）
     * 在日志检索、限流或 ACL 中被视为不同 IP。非法输入返回 {@code null}。
     */
    public static String normalize(String candidate) {
        if (candidate == null || candidate.isBlank()) {
            return null;
        }
        var trimmedIp = candidate.trim();
        if (IPV4_PATTERN.matcher(trimmedIp).matches()) {
            return trimmedIp;
        }
        InetAddress parsedAddress = parse(trimmedIp);
        return parsedAddress == null ? null : parsedAddress.getHostAddress();
    }

    /** 安全解析 IPv4 / IPv6 字面量为 {@link InetAddress}（绝不触发 DNS 解析），非法输入返回 {@code null}。 */
    public static InetAddress parse(String candidate) {
        if (candidate == null || candidate.isBlank()) {
            return null;
        }
        var trimmedIp = candidate.trim();
        if (IPV4_PATTERN.matcher(trimmedIp).matches() || isCandidateIpv6(trimmedIp)) {
            return resolveWithoutDns(trimmedIp);
        }
        return null;
    }

    private static boolean isCandidateIpv6(String trimmedIp) {
        return trimmedIp.indexOf(':') >= 0 && IPV6_CHARSET.matcher(trimmedIp).matches();
    }

    private static InetAddress resolveWithoutDns(String validatedLiteral) {
        try {
            return InetAddress.getByName(validatedLiteral);
        } catch (UnknownHostException ex) {
            return null;
        }
    }
}
