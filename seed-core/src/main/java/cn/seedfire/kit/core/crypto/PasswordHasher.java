package cn.seedfire.kit.core.crypto;

import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

/**
 * 基于 {@code PBKDF2WithHmacSHA256} 的无状态口令哈希与校验器（纯 JDK 零依赖、线程安全）。
 *
 * <p><b>编码格式</b>：{@code pbkdf2$<iterations>$<saltBase64>$<hashBase64>}（标准 Base64 编码）。
 *
 * <p><b>安全加固</b>：
 * <ul>
 *   <li>校验时使用 {@link MessageDigest#isEqual} 执行常量时间比对；</li>
 *   <li>严格限制解析出的迭代次数在 {@value #MIN_ITERATIONS} ~ {@value #MAX_ITERATIONS}、盐长度在 {@value #MIN_SALT_BYTES} ~ {@value #MAX_SALT_BYTES} 字节、
 *       哈希长度在 {@value #MIN_HASH_BYTES} ~ {@value #MAX_HASH_BYTES} 字节，抵御篡改密文触发空盐绕过或 CPU/内存 DoS；</li>
 *   <li>提供 {@link #needsRehash(String)} 支持未来提升迭代次数时在登录流程中无缝平滑升级历史口令哈希。</li>
 * </ul>
 */
public final class PasswordHasher {

    /** 默认迭代次数（120,000 次）。 */
    public static final int DEFAULT_ITERATIONS = 120_000;

    /** 允许校验的最小迭代次数。 */
    public static final int MIN_ITERATIONS = 10_000;

    /** 允许校验的最大迭代次数（防篡改密文触发 CPU DoS）。 */
    public static final int MAX_ITERATIONS = 1_000_000;

    /** 默认随机盐字节数（128-bit）。 */
    public static final int DEFAULT_SALT_BYTES = 16;

    /** 允许校验的最小随机盐字节数。 */
    public static final int MIN_SALT_BYTES = 8;

    /** 允许校验的最大随机盐字节数。 */
    public static final int MAX_SALT_BYTES = 64;

    /** 默认派生密钥字节数（256-bit）。 */
    public static final int DEFAULT_HASH_BYTES = 32;

    /** 允许校验的最小派生密钥字节数（128-bit）。 */
    public static final int MIN_HASH_BYTES = 16;

    /** 允许校验的最大派生密钥字节数（512-bit）。 */
    public static final int MAX_HASH_BYTES = 64;

    /** 使用默认参数（120,000 次迭代）的共享无状态实例。 */
    public static final PasswordHasher DEFAULT = new PasswordHasher(DEFAULT_ITERATIONS);

    private static final String PREFIX = "pbkdf2";                            // 编码格式协议前缀
    private static final String ALGORITHM = "PBKDF2WithHmacSHA256";           // JCA 密钥派生算法名
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();     // 共享安全随机源

    private final int iterations;    // 当前实例使用的 PBKDF2 迭代次数

    /** 使用默认迭代次数（{@value #DEFAULT_ITERATIONS}）创建哈希器。 */
    public PasswordHasher() {
        this(DEFAULT_ITERATIONS);
    }

    /** 使用指定迭代次数创建哈希器（须位于 {@value #MIN_ITERATIONS} ~ {@value #MAX_ITERATIONS} 闭区间）。 */
    public PasswordHasher(int iterations) {
        if (iterations < MIN_ITERATIONS || iterations > MAX_ITERATIONS) {
            throw new IllegalArgumentException(
                    "iterations must be between " + MIN_ITERATIONS + " and " + MAX_ITERATIONS + ": " + iterations);
        }
        this.iterations = iterations;
    }

    /** 返回当前实例配置的迭代次数。 */
    public int iterations() {
        return this.iterations;
    }

    /**
     * 对明文口令生成带随机盐的 PBKDF2 编码哈希。
     *
     * @param rawPassword 明文口令（不可为 {@code null} 或空串）
     * @return {@code pbkdf2$<iterations>$<saltBase64>$<hashBase64>}
     * @throws IllegalArgumentException {@code rawPassword} 为 {@code null} 或空串时抛出
     */
    public String hash(String rawPassword) {
        if (rawPassword == null || rawPassword.isEmpty()) {
            throw new IllegalArgumentException("rawPassword must not be empty");
        }
        byte[] salt = new byte[DEFAULT_SALT_BYTES];
        SECURE_RANDOM.nextBytes(salt);
        byte[] derivedKey = deriveKey(rawPassword, salt, this.iterations, DEFAULT_HASH_BYTES * 8);
        var encoder = Base64.getEncoder();
        return PREFIX + "$" + this.iterations + "$" + encoder.encodeToString(salt) + "$" + encoder.encodeToString(derivedKey);
    }

    /**
     * 常量时间校验明文口令与已存储哈希是否匹配（任何空值或非法格式均安全返回 {@code false}）。
     *
     * @param rawPassword 待校验明文口令
     * @param storedHash  已存储的编码哈希串
     * @return 匹配返回 {@code true}，否则返回 {@code false}
     */
    public boolean matches(String rawPassword, String storedHash) {
        if (rawPassword == null || rawPassword.isEmpty() || storedHash == null || storedHash.isBlank()) {
            return false;
        }
        var parsedHash = parse(storedHash);
        if (parsedHash == null) {
            return false;
        }
        byte[] actualHash = deriveKey(
                rawPassword, parsedHash.salt(), parsedHash.iterations(), parsedHash.expectedHash().length * 8);
        return MessageDigest.isEqual(actualHash, parsedHash.expectedHash());
    }

    /**
     * 判断已存储的有效哈希是否低于当前安全基线（迭代次数、盐长度或派生密钥长度低于当前默认值）。
     *
     * <p>建议在 {@link #matches(String, String)} 返回 {@code true} 后调用；对于非法或空格式返回 {@code false}。
     *
     * @param storedHash 已存储的编码哈希串
     * @return 需要重新哈希升级时返回 {@code true}
     */
    public boolean needsRehash(String storedHash) {
        var parsedHash = parse(storedHash);
        if (parsedHash == null) {
            return false;
        }
        return parsedHash.iterations() < this.iterations
                || parsedHash.salt().length < DEFAULT_SALT_BYTES
                || parsedHash.expectedHash().length < DEFAULT_HASH_BYTES;
    }

    private static ParsedHash parse(String storedHash) {
        if (storedHash == null || storedHash.isBlank()) {
            return null;
        }
        String[] segments = storedHash.split("\\$", -1);
        if (segments.length != 4 || !PREFIX.equals(segments[0])) {
            return null;
        }

        // 解析并校验迭代次数上下界
        int parsedIterations = parseBoundedIterations(segments[1]);
        if (parsedIterations < 0) {
            return null;
        }

        // 解码并校验盐值与哈希字节长度
        byte[] salt = decodeBase64InRange(segments[2], MIN_SALT_BYTES, MAX_SALT_BYTES);
        byte[] expectedHash = decodeBase64InRange(segments[3], MIN_HASH_BYTES, MAX_HASH_BYTES);
        if (salt == null || expectedHash == null) {
            return null;
        }
        return new ParsedHash(parsedIterations, salt, expectedHash);
    }

    private static int parseBoundedIterations(String rawIterations) {
        try {
            int parsed = Integer.parseInt(rawIterations);
            return (parsed < MIN_ITERATIONS || parsed > MAX_ITERATIONS) ? -1 : parsed;
        } catch (NumberFormatException ex) {
            return -1;
        }
    }

    private static byte[] decodeBase64InRange(String encoded, int minBytes, int maxBytes) {
        try {
            byte[] decoded = Base64.getDecoder().decode(encoded);
            return (decoded.length < minBytes || decoded.length > maxBytes) ? null : decoded;
        } catch (IllegalArgumentException ex) {
            return null;
        }
    }

    private static byte[] deriveKey(String rawPassword, byte[] salt, int iterations, int keyLengthBits) {
        var keySpec = new PBEKeySpec(rawPassword.toCharArray(), salt, iterations, keyLengthBits);
        try {
            var keyFactory = SecretKeyFactory.getInstance(ALGORITHM);
            return keyFactory.generateSecret(keySpec).getEncoded();
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException("PBKDF2WithHmacSHA256 unavailable", ex);
        } finally {
            keySpec.clearPassword();
        }
    }

    private record ParsedHash(
            int iterations,         // 解析出的迭代次数
            byte[] salt,            // 解码后的随机盐字节
            byte[] expectedHash     // 解码后的目标派生哈希字节
    ) {
    }
}
