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

    private static final String MASK = "****";           // 默认 4 星脱敏掩码
    private static final String SHORT_MASK = "***";      // 邮箱与 IPv4 末段 3 星掩码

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
        var normalizedPhone = phone.strip();
        var countryPrefix = "";
        var phoneBody = normalizedPhone;
        if (normalizedPhone.startsWith("+86")) {
            int bodyStartIndex = 3;
            if (bodyStartIndex < normalizedPhone.length()
                    && (normalizedPhone.charAt(bodyStartIndex) == ' ' || normalizedPhone.charAt(bodyStartIndex) == '-')) {
                bodyStartIndex++;
            }
            countryPrefix = normalizedPhone.substring(0, bodyStartIndex);
            phoneBody = normalizedPhone.substring(bodyStartIndex);
        }

        String maskedBody;
        if (phoneBody.length() >= 11) {
            maskedBody = phoneBody.substring(0, 3) + MASK + phoneBody.substring(phoneBody.length() - 4);
        } else if (phoneBody.length() >= 7) {
            maskedBody = phoneBody.substring(0, 2) + MASK + phoneBody.substring(phoneBody.length() - 2);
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
        var normalizedEmail = email.strip();
        int atIndex = normalizedEmail.indexOf('@');
        if (atIndex <= 0 || atIndex == normalizedEmail.length() - 1 || atIndex != normalizedEmail.lastIndexOf('@')) {
            return maskGeneric(normalizedEmail);
        }
        int firstCharLength = Character.charCount(normalizedEmail.codePointAt(0));
        return normalizedEmail.substring(0, firstCharLength) + SHORT_MASK + normalizedEmail.substring(atIndex);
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
        var normalizedKey = accessKey.strip();
        var matchedPrefix = findLongestMatchingPrefix(normalizedKey, knownPrefixes);
        if (matchedPrefix != null) {
            var remainder = normalizedKey.substring(matchedPrefix.length());
            if (remainder.length() > 4) {
                return matchedPrefix + MASK + remainder.substring(remainder.length() - 4);
            }
            return matchedPrefix + MASK;
        }
        if (normalizedKey.length() > 8) {
            return normalizedKey.substring(0, 4) + MASK + normalizedKey.substring(normalizedKey.length() - 4);
        }
        if (normalizedKey.length() > 4) {
            return normalizedKey.substring(0, 2) + MASK;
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
        var normalizedValue = value.strip();
        if (visiblePrefixLength <= 0 || normalizedValue.length() <= visiblePrefixLength) {
            return MASK;
        }
        return normalizedValue.substring(0, visiblePrefixLength) + MASK;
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
        var normalizedIp = ip.strip();
        if (!IpAddresses.isValidLiteral(normalizedIp)) {
            return maskGeneric(normalizedIp);
        }
        if (normalizedIp.indexOf(':') < 0) {
            int lastDot = normalizedIp.lastIndexOf('.');
            return lastDot > 0 ? normalizedIp.substring(0, lastDot + 1) + SHORT_MASK : maskGeneric(normalizedIp);
        }
        return maskIpv6(normalizedIp);
    }

    /** 身份证号脱敏：长度 {@code >= 11}（至少遮蔽 4 位）时保留前 3 后 4，否则退化为 {@link #maskGeneric(String)}。 */
    public static String maskIdCard(String idCard) {
        if (idCard == null || idCard.isBlank()) {
            return idCard;
        }
        var normalizedIdCard = idCard.strip();
        if (normalizedIdCard.length() >= 11) {
            return normalizedIdCard.substring(0, 3) + MASK + normalizedIdCard.substring(normalizedIdCard.length() - 4);
        }
        return maskGeneric(normalizedIdCard);
    }

    /** 银行卡号脱敏：长度 {@code >= 12}（至少遮蔽 4 位）时保留前 4 后 4，否则退化为 {@link #maskGeneric(String)}。 */
    public static String maskBankCard(String cardNo) {
        if (cardNo == null || cardNo.isBlank()) {
            return cardNo;
        }
        var normalizedCardNo = cardNo.strip();
        if (normalizedCardNo.length() >= 12) {
            return normalizedCardNo.substring(0, 4) + MASK + normalizedCardNo.substring(normalizedCardNo.length() - 4);
        }
        return maskGeneric(normalizedCardNo);
    }

    /** 姓名脱敏（按 Unicode 码点切分，防生僻字代理对截断）：1 字返回 {@code *}，2 字返回 {@code 张*}，3 字及以上保留首尾（如 {@code 张*三}）。 */
    public static String maskName(String name) {
        if (name == null || name.isBlank()) {
            return name;
        }
        int[] codePoints = name.strip().codePoints().toArray();
        if (codePoints.length == 1) {
            return "*";
        }
        if (codePoints.length == 2) {
            return new String(codePoints, 0, 1) + "*";
        }
        return new String(codePoints, 0, 1) + "*" + new String(codePoints, codePoints.length - 1, 1);
    }

    /** 通用脱敏（按 Unicode 码点切分）：长度 {@code <= 2} 返回 {@code ****}，{@code 3~6} 保留首字符 + {@code ****}，更长保留前 2 后 2。 */
    public static String maskGeneric(String value) {
        if (value == null || value.isBlank()) {
            return value;
        }
        int[] codePoints = value.strip().codePoints().toArray();
        if (codePoints.length <= 2) {
            return MASK;
        }
        if (codePoints.length <= 6) {
            return new String(codePoints, 0, 1) + MASK;
        }
        return new String(codePoints, 0, 2) + MASK + new String(codePoints, codePoints.length - 2, 2);
    }

    private static String findLongestMatchingPrefix(String value, String[] knownPrefixes) {
        if (knownPrefixes == null) {
            return null;
        }
        String matchedPrefix = null;
        for (String prefix : knownPrefixes) {
            if (prefix != null && !prefix.isEmpty() && value.startsWith(prefix)) {
                if (matchedPrefix == null || prefix.length() > matchedPrefix.length()) {
                    matchedPrefix = prefix;
                }
            }
        }
        return matchedPrefix;
    }

    private static String maskIpv6(String normalizedIp) {
        String[] segments = normalizedIp.split(":", -1);
        if (segments.length >= 2 && !segments[0].isEmpty() && !segments[1].isEmpty()) {
            return segments[0] + ":" + segments[1] + ":" + MASK;
        }
        if (segments.length >= 2 && !segments[0].isEmpty()) {
            return segments[0] + "::" + MASK;
        }
        return "::" + MASK;
    }
}
