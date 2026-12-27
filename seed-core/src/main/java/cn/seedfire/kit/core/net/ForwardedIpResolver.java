package cn.seedfire.kit.core.net;

import java.net.InetAddress;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;

/**
 * 防伪造真实客户端 IP 提取器（纯 JDK，零 Web 容器依赖）。
 *
 * <p>同时适用于 Servlet、WebFlux、Netty 或自研网关，遵循防伪造解析策略：
 * <ol>
 *   <li>先校验并规范化 TCP 直连对端 IP（{@code remoteIp}），若非法直接返回 {@link #UNKNOWN}，防止未校验原始字符串进入日志；</li>
 *   <li>若直连对端不在可信代理白名单内（支持单 IP 与 CIDR 网段），无视所有代理转发头，直接返回规范化后的对端 IP；</li>
 *   <li>若直连对端为可信代理且启用 {@code preferXRealIp}，优先取规范化后的 {@code X-Real-IP}；</li>
 *   <li>若显式启用 {@code allowXffFallback}，从右向左遍历 {@code X-Forwarded-For}，跳过可信代理取第一个不可信 IP。</li>
 * </ol>
 */
public final class ForwardedIpResolver {

    /** 无法解析来源 IP 时的兜底值。 */
    public static final String UNKNOWN = "unknown";

    /** 常见单跳真实 IP 转发头。 */
    public static final String HEADER_X_REAL_IP = "X-Real-IP";

    /** 标准多跳代理转发头。 */
    public static final String HEADER_X_FORWARDED_FOR = "X-Forwarded-For";

    private final List<CidrRule> trustedProxyRules;    // 已解析的可信代理 CIDR 规则集
    private final List<String> invalidTrustedProxies;  // 构造时无法解析的非法代理配置条目
    private final boolean preferXRealIp;               // 可信代理场景下是否优先取 X-Real-IP
    private final boolean allowXffFallback;            // 是否允许回退解析 X-Forwarded-For

    /**
     * 创建真实客户端 IP 提取器。
     *
     * @param trustedProxies   可信代理单 IP 或 CIDR 列表（非法条目会被忽略并记录到 {@link #invalidTrustedProxies()}）
     * @param preferXRealIp    可信代理场景下是否优先取 {@code X-Real-IP}
     * @param allowXffFallback 是否允许回退解析 {@code X-Forwarded-For}（从右向左跳过可信代理）
     */
    public ForwardedIpResolver(Collection<String> trustedProxies,
                               boolean preferXRealIp,
                               boolean allowXffFallback) {
        List<CidrRule> validRules = new ArrayList<>();
        List<String> invalidEntries = new ArrayList<>();
        if (trustedProxies != null) {
            for (String rawEntry : trustedProxies) {
                if (rawEntry == null || rawEntry.isBlank()) {
                    continue;
                }
                var parsedRule = CidrRule.tryParse(rawEntry);
                if (parsedRule != null) {
                    validRules.add(parsedRule);
                } else {
                    invalidEntries.add(rawEntry.trim());
                }
            }
        }
        this.trustedProxyRules = List.copyOf(validRules);
        this.invalidTrustedProxies = List.copyOf(invalidEntries);
        this.preferXRealIp = preferXRealIp;
        this.allowXffFallback = allowXffFallback;
    }

    /** 返回构造时未能解析的非法可信代理条目列表（不可变），便于应用启动期输出告警日志排查配置笔误。 */
    public List<String> invalidTrustedProxies() {
        return this.invalidTrustedProxies;
    }

    /** 判断给定对端 IP 是否命中可信代理白名单。 */
    public boolean isTrustedProxy(String remoteIp) {
        if (this.trustedProxyRules.isEmpty()) {
            return false;
        }
        InetAddress parsedAddress = IpAddresses.parse(remoteIp);
        if (parsedAddress == null) {
            return false;
        }
        byte[] addressBytes = parsedAddress.getAddress();
        for (CidrRule rule : this.trustedProxyRules) {
            if (rule.matches(addressBytes)) {
                return true;
            }
        }
        return false;
    }

    /**
     * 提取真实客户端 IP；当 {@code remoteIp} 为空或非法字面量时返回 {@link #UNKNOWN}。
     *
     * @param remoteIp      TCP 直连对端 IP
     * @param xRealIp       请求头 {@code X-Real-IP} 值（可空）
     * @param xForwardedFor 请求头 {@code X-Forwarded-For} 值（可空）
     * @return 规范化后的真实客户端 IP，或 {@link #UNKNOWN}
     */
    public String resolve(String remoteIp, String xRealIp, String xForwardedFor) {
        var normalizedRemoteIp = IpAddresses.normalize(remoteIp);
        if (normalizedRemoteIp == null) {
            return UNKNOWN;
        }
        if (!isTrustedProxy(normalizedRemoteIp)) {
            return normalizedRemoteIp;
        }

        // 优先尝试 X-Real-IP
        if (this.preferXRealIp) {
            var candidateIp = IpAddresses.normalize(xRealIp);
            if (candidateIp != null) {
                return candidateIp;
            }
        }

        // 按需回退解析 X-Forwarded-For（从右向左跳过可信代理）
        if (this.allowXffFallback) {
            var forwardedClientIp = resolveFromXForwardedFor(xForwardedFor);
            if (forwardedClientIp != null) {
                return forwardedClientIp;
            }
        }

        return normalizedRemoteIp;
    }

    private String resolveFromXForwardedFor(String xForwardedFor) {
        if (xForwardedFor == null || xForwardedFor.isBlank()) {
            return null;
        }
        String[] hops = xForwardedFor.split(",");
        for (int i = hops.length - 1; i >= 0; i--) {
            var normalizedHop = IpAddresses.normalize(hops[i]);
            if (normalizedHop != null && !isTrustedProxy(normalizedHop)) {
                return normalizedHop;
            }
        }
        return null;
    }
}
