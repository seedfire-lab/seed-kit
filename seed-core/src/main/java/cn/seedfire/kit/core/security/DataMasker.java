package cn.seedfire.kit.core.security;

import cn.seedfire.kit.core.net.IpAddresses;

/**
 * 面向前端展示与公网只读（VIEWER）演示态的字段级脱敏工具（纯 JDK 零依赖、无状态）。
 *
 * <p>与面向整段日志/JSON 正文防泄露的 {@link LogMessageSanitizer} / {@link SensitiveDataSanitizer} 职责互补。
 *
 * <p><b>空值安全契约</b>：所有方法对 {@code null} 原样返回 {@code null}，对纯空白串原样返回，绝不抛出异常。
 */
public final class DataMasker {

    private static final String MASK = "****";

    private DataMasker() {
    }

    /**
     * 手机号脱敏：优先识别并保留 {@code +86}（含可选空格或 {@code -}）国家码前缀，
     * 对 11 位及以上标准号保留前 3 后 4（如 {@code 138****8000}、{@code +86 138****8000}），
     * 对 7~10 位短号保留前 2 后 2，过短返回 {@code ****}。
     */
    public static String maskPhone(String phone) {
        if (phone == null || phone.isBlank()) {
            return phone;
        }
        String s = phone.strip();
        String countryPrefix = "";
        String body = s;
        if (s.startsWith("+86")) {
            int idx = 3;
            if (idx < s.length() && (s.charAt(idx) == ' ' || s.charAt(idx) == '-')) {
                idx++;
            }
            countryPrefix = s.substring(0, idx);
            body = s.substring(idx);
        }
        String maskedBody;
        if (body.length() >= 11) {
            maskedBody = body.substring(0, 3) + MASK + body.substring(body.length() - 4);
        } else if (body.length() >= 7) {
            maskedBody = body.substring(0, 2) + MASK + body.substring(body.length() - 2);
        } else {
            maskedBody = MASK;
        }
        return countryPrefix + maskedBody;
    }

    /**
     * 邮箱脱敏：保留本地名首字符（按 Unicode 码点）与 {@code @domain}（如 {@code a***@seedfire.cn}）；
     * 非法格式（无 {@code @}、含多个 {@code @} 或 {@code @} 位于首尾）退化为 {@link #maskGeneric(String)}。
     */
    public static String maskEmail(String email) {
        if (email == null || email.isBlank()) {
            return email;
        }
        String s = email.strip();
        int at = s.indexOf('@');
        if (at <= 0 || at == s.length() - 1 || at != s.lastIndexOf('@')) {
            return maskGeneric(s);
        }
        int firstCharLen = Character.charCount(s.codePointAt(0));
        return s.substring(0, firstCharLen) + "***" + s.substring(at);
    }

    /**
     * AccessKey / API Key 脱敏：
     * <ul>
     *   <li>若命中 {@code knownPrefixes}（优先最长前缀匹配），当剩余长度 {@code > 4} 时保留前缀 + {@code ****} + 末 4 位，
     *       当剩余长度 {@code <= 4} 时仅保留前缀 + {@code ****}（严禁暴露完整明文）；</li>
     *   <li>未命中已知前缀时，长度 {@code > 8} 保留前 4 后 4，长度 {@code 5~8} 保留前 2 + {@code ****}，否则返回 {@code ****}。</li>
     * </ul>
     */
    public static String maskAccessKey(String accessKey, String... knownPrefixes) {
        if (accessKey == null || accessKey.isBlank()) {
            return accessKey;
        }
        String s = accessKey.strip();
        String matchedPrefix = null;
        if (knownPrefixes != null) {
            for (String prefix : knownPrefixes) {
                if (prefix != null && !prefix.isEmpty() && s.startsWith(prefix)) {
                    if (matchedPrefix == null || prefix.length() > matchedPrefix.length()) {
                        matchedPrefix = prefix;
                    }
                }
            }
        }
        if (matchedPrefix != null) {
            String remainder = s.substring(matchedPrefix.length());
            if (remainder.length() > 4) {
                return matchedPrefix + MASK + remainder.substring(remainder.length() - 4);
            }
            return matchedPrefix + MASK;
        }
        if (s.length() > 8) {
            return s.substring(0, 4) + MASK + s.substring(s.length() - 4);
        }
        if (s.length() > 4) {
            return s.substring(0, 2) + MASK;
        }
        return MASK;
    }

    /**
     * 仅保留前 {@code visiblePrefixLength} 位，其余替换为 {@code ****}；
     * 当字符串长度 {@code <= visiblePrefixLength} 或 {@code visiblePrefixLength <= 0} 时直接返回 {@code ****} 以防明文全量暴露。
     */
    public static String maskPrefix(String value, int visiblePrefixLength) {
        if (value == null || value.isBlank()) {
            return value;
        }
        String s = value.strip();
        if (visiblePrefixLength <= 0 || s.length() <= visiblePrefixLength) {
            return MASK;
        }
        return s.substring(0, visiblePrefixLength) + MASK;
    }

    /**
     * IP 地址脱敏：先通过 {@link IpAddresses#isValidLiteral(String)} 校验合法性（不触发 DNS 解析），
     * IPv4 隐去末段（如 {@code 203.0.113.***}），IPv6 保留前 2 组并兼容压缩写法（如 {@code 2001:db8:****}、{@code fe80::****}、{@code ::****}）；
     * 非合法 IP 字面量（含带冒号的非 IP 文本如 URL）统一退化为 {@link #maskGeneric(String)}。
     */
    public static String maskIp(String ip) {
        if (ip == null || ip.isBlank()) {
            return ip;
        }
        String s = ip.strip();
        if (!IpAddresses.isValidLiteral(s)) {
            return maskGeneric(s);
        }
        if (s.indexOf(':') < 0) {
            int lastDot = s.lastIndexOf('.');
            if (lastDot > 0) {
                return s.substring(0, lastDot + 1) + "***";
            }
            return maskGeneric(s);
        }
        String[] parts = s.split(":", -1);
        if (parts.length >= 2 && !parts[0].isEmpty() && !parts[1].isEmpty()) {
            return parts[0] + ":" + parts[1] + ":" + MASK;
        }
        if (parts.length >= 2 && !parts[0].isEmpty()) {
            return parts[0] + "::" + MASK;
        }
        return "::" + MASK;
    }

    /** 身份证号脱敏：长度 {@code >= 11}（至少遮蔽 4 位）时保留前 3 后 4，否则退化为 {@link #maskGeneric(String)}。 */
    public static String maskIdCard(String idCard) {
        if (idCard == null || idCard.isBlank()) {
            return idCard;
        }
        String s = idCard.strip();
        if (s.length() >= 11) {
            return s.substring(0, 3) + MASK + s.substring(s.length() - 4);
        }
        return maskGeneric(s);
    }

    /** 银行卡号脱敏：长度 {@code >= 12}（至少遮蔽 4 位）时保留前 4 后 4，否则退化为 {@link #maskGeneric(String)}。 */
    public static String maskBankCard(String cardNo) {
        if (cardNo == null || cardNo.isBlank()) {
            return cardNo;
        }
        String s = cardNo.strip();
        if (s.length() >= 12) {
            return s.substring(0, 4) + MASK + s.substring(s.length() - 4);
        }
        return maskGeneric(s);
    }

    /**
     * 姓名脱敏（按 Unicode 码点切分，防生僻字代理对截断）：1 字返回 {@code *}，2 字返回 {@code 张*}，3 字及以上保留首尾（如 {@code 张*三}）。
     */
    public static String maskName(String name) {
        if (name == null || name.isBlank()) {
            return name;
        }
        int[] cps = name.strip().codePoints().toArray();
        if (cps.length == 1) {
            return "*";
        }
        if (cps.length == 2) {
            return new String(cps, 0, 1) + "*";
        }
        return new String(cps, 0, 1) + "*" + new String(cps, cps.length - 1, 1);
    }

    /** 通用脱敏（按 Unicode 码点切分）：长度 {@code <= 2} 返回 {@code ****}，{@code 3~6} 保留首字符 + {@code ****}，更长保留前 2 后 2。 */
    public static String maskGeneric(String value) {
        if (value == null || value.isBlank()) {
            return value;
        }
        int[] cps = value.strip().codePoints().toArray();
        if (cps.length <= 2) {
            return MASK;
        }
        if (cps.length <= 6) {
            return new String(cps, 0, 1) + MASK;
        }
        return new String(cps, 0, 2) + MASK + new String(cps, cps.length - 2, 2);
    }
}
