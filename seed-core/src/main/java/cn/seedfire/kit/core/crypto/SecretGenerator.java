package cn.seedfire.kit.core.crypto;

import java.security.SecureRandom;
import java.util.Base64;
import java.util.HexFormat;

/**
 * 基于 {@link SecureRandom} 的高熵凭据与可读短口令生成器（无状态、线程安全）。
 *
 * <p>适用于生成 AK/SK、商户密钥、签名 Secret、临时演示通行口令等安全随机凭证。
 */
public final class SecretGenerator {

    /** 去除 {@code 0/O/1/I} 易混淆字符的 32 进制可读字符集（长度 32 = 2^5，无取模偏差）。 */
    public static final String READABLE_ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ";

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();                                // 安全随机源
    private static final Base64.Encoder URL_SAFE_ENCODER = Base64.getUrlEncoder().withoutPadding();      // URL 安全无填充 Base64 编码器
    private static final HexFormat LOWER_HEX = HexFormat.of();                                           // 小写十六进制格式化器

    private SecretGenerator() {
    }

    /** 生成指定随机字节数的 URL-safe Base64（无填充）高熵字符串。 */
    public static String randomUrlSafe(int numBytes) {
        return URL_SAFE_ENCODER.encodeToString(randomBytes(numBytes));
    }

    /** 生成带前缀的 URL-safe Base64（无填充）高熵字符串（{@code prefix} 为 {@code null} 时视为空串）。 */
    public static String randomUrlSafe(String prefix, int numBytes) {
        return (prefix == null ? "" : prefix) + randomUrlSafe(numBytes);
    }

    /** 生成指定随机字节数的小写十六进制高熵字符串（输出长度为 {@code numBytes * 2}）。 */
    public static String randomHex(int numBytes) {
        return LOWER_HEX.formatHex(randomBytes(numBytes));
    }

    /** 生成带前缀的小写十六进制高熵字符串（{@code prefix} 为 {@code null} 时视为空串）。 */
    public static String randomHex(String prefix, int numBytes) {
        return (prefix == null ? "" : prefix) + randomHex(numBytes);
    }

    /**
     * 生成分组可读高熵短口令（如 {@code SF-XXXX-XXXX-XXXX}），仅使用 {@link #READABLE_ALPHABET}。
     *
     * @param prefix      可选前缀（为空或空白时不加前缀；非空时自动与首组以 {@code -} 连接，末尾已带 {@code -} 不重复拼接）
     * @param groups      分组数量（须 {@code >= 1}）
     * @param groupLength 每组字符数（须 {@code >= 1}）
     * @return 生成的可读短口令
     * @throws IllegalArgumentException {@code groups < 1} 或 {@code groupLength < 1} 时抛出
     */
    public static String randomReadableCode(String prefix, int groups, int groupLength) {
        if (groups < 1) {
            throw new IllegalArgumentException("groups must be >= 1: " + groups);
        }
        if (groupLength < 1) {
            throw new IllegalArgumentException("groupLength must be >= 1: " + groupLength);
        }

        int alphabetLength = READABLE_ALPHABET.length();
        var codeBuilder = new StringBuilder(groups * (groupLength + 1) + 8);
        if (prefix != null && !prefix.isBlank()) {
            var cleanPrefix = prefix.strip();
            codeBuilder.append(cleanPrefix);
            if (!cleanPrefix.endsWith("-")) {
                codeBuilder.append('-');
            }
        }

        for (int groupIndex = 0; groupIndex < groups; groupIndex++) {
            if (groupIndex > 0) {
                codeBuilder.append('-');
            }
            for (int charIndex = 0; charIndex < groupLength; charIndex++) {
                codeBuilder.append(READABLE_ALPHABET.charAt(SECURE_RANDOM.nextInt(alphabetLength)));
            }
        }
        return codeBuilder.toString();
    }

    private static byte[] randomBytes(int numBytes) {
        if (numBytes < 1) {
            throw new IllegalArgumentException("numBytes must be >= 1: " + numBytes);
        }
        byte[] bytes = new byte[numBytes];
        SECURE_RANDOM.nextBytes(bytes);
        return bytes;
    }
}
