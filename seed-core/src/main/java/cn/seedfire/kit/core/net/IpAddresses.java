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

    private static final Pattern IPV4 = Pattern.compile(
            "^((25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)\\.){3}(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)$");

    /** 仅允许 IPv6 字面量合法字符，保证 InetAddress.getByName 不会触发 DNS 查询。 */
    private static final Pattern IPV6_CHARSET = Pattern.compile("^[0-9a-fA-F:.]+$");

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
        String trimmed = candidate.trim();
        if (IPV4.matcher(trimmed).matches()) {
            return true;
        }
        if (trimmed.indexOf(':') >= 0 && IPV6_CHARSET.matcher(trimmed).matches()) {
            try {
                InetAddress.getByName(trimmed);
                return true;
            } catch (UnknownHostException ex) {
                return false;
            }
        }
        return false;
    }

    /**
     * 校验并规范化 IP 字面量，避免同一 IPv6 地址的不同写法（如 {@code 2001:0db8:0:0:0:0:0:1} 与 {@code 2001:db8::1}）
     * 在日志检索、限流或 ACL 中被视为不同 IP。非法输入返回 {@code null}。
     */
    public static String normalize(String candidate) {
        if (candidate == null || candidate.isBlank()) {
            return null;
        }
        String trimmed = candidate.trim();
        if (IPV4.matcher(trimmed).matches()) {
            return trimmed;
        }
        InetAddress addr = parse(trimmed);
        return addr == null ? null : addr.getHostAddress();
    }

    /**
     * 安全解析 IPv4 / IPv6 字面量为 {@link InetAddress}（绝不触发 DNS 解析），非法输入返回 {@code null}。
     */
    public static InetAddress parse(String candidate) {
        if (candidate == null || candidate.isBlank()) {
            return null;
        }
        String trimmed = candidate.trim();
        if (IPV4.matcher(trimmed).matches()
                || (trimmed.indexOf(':') >= 0 && IPV6_CHARSET.matcher(trimmed).matches())) {
            try {
                return InetAddress.getByName(trimmed);
            } catch (UnknownHostException ex) {
                return null;
            }
        }
        return null;
    }
}
