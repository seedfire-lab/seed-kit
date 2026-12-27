package cn.seedfire.kit.core.crypto;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ThreadLocalRandom;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import cn.seedfire.kit.core.security.SecretValue;

/**
 * AES-256-GCM 多版本密钥环信封加解密器（不可变、线程安全）。
 *
 * <p><b>信封格式</b>：
 * <pre>{@code {keyVersion}:{base64(iv_12B || ciphertext || gcmTag_16B)}}</pre>
 * 固定使用 12 字节随机 IV 与 128-bit（16 字节）GCM 认证标签。
 *
 * <p><b>安全契约</b>：
 * <ul>
 *   <li>每次加密生成全新随机 IV（默认使用 16 分片 {@link SecureRandom} 池，兼容虚拟线程），禁止复用同一 (Key, IV) 对；</li>
 *   <li>支持强绑定 AAD（附加认证数据，如业务记录主键/编码），防止密文被跨行替换；</li>
 *   <li>密钥环按插入顺序维护：首个版本（或显式指定的 {@code currentVersion}）用于新数据加密，历史版本用于平滑解密轮换，禁止重复版本号；</li>
 *   <li>解密文本默认返回 {@link SecretValue}，降低明文在日志或对象 {@code toString()} 中泄露的风险。</li>
 * </ul>
 */
public final class AesGcmEnvelopeCipher {

    private static final String TRANSFORMATION = "AES/GCM/NoPadding";            // 对称认证加密算法标识
    private static final int IV_LENGTH = 12;                                     // GCM 标准 96-bit 随机 IV 长度（字节）
    private static final int TAG_BITS = 128;                                     // GCM 认证标签位数
    private static final int TAG_BYTES = TAG_BITS / 8;                           // GCM 认证标签字节数
    private static final int MIN_ENVELOPE_BYTES = IV_LENGTH + TAG_BYTES;         // 合法信封载荷最小字节数（IV + Tag）
    private static final int KEY_BYTES = 32;                                     // AES-256 密钥长度（字节）
    private static final int RANDOM_POOL_SIZE = 16;                              // 默认分片 SecureRandom 池大小

    private static final SecureRandom[] RANDOM_POOL = new SecureRandom[RANDOM_POOL_SIZE];

    static {
        for (int i = 0; i < RANDOM_POOL_SIZE; i++) {
            RANDOM_POOL[i] = new SecureRandom();
        }
    }

    private final SecureRandom customRandom;          // 可选外部注入随机源（null 时使用默认分片池）
    private final Map<String, SecretKey> keyRing;     // 按版本号索引的只读 AES-256 密钥环
    private final String currentVersion;              // 当前主加密密钥版本（未配置时为 null）

    private AesGcmEnvelopeCipher(Map<String, SecretKey> keyRing, String currentVersion, SecureRandom customRandom) {
        this.keyRing = Collections.unmodifiableMap(keyRing);
        this.currentVersion = currentVersion;
        this.customRandom = customRandom;
    }

    // ---------- 构造工厂 ----------

    /**
     * 从逗号分隔的密钥规范字符串构建加密器。
     *
     * <p>格式示例：{@code v2:<base64-32B>,v1:<base64-32B>}（首个版本作为当前加密版本，条目两侧空白会自动剥离）。
     * 若入参为 {@code null} 或纯空白，返回未配置状态的实例（{@link #isConfigured()} 为 {@code false}，
     * 调用加解密将 fail-closed 抛出 {@link CryptoException}）；若非空白但不含任何有效条目（如 {@code " , "}），
     * 将直接抛出 {@link IllegalArgumentException} 快速暴露配置错误。
     *
     * @param keySpec 逗号分隔的 {@code version:base64Key} 密钥环配置（可为 {@code null} 或空白）
     * @return 构建完成的加解密器实例
     * @throws IllegalArgumentException 密钥条目格式错误、无有效条目、版本号非法或重复、Base64 非法或解码长度非 32 字节时抛出
     */
    public static AesGcmEnvelopeCipher fromKeySpec(String keySpec) {
        return parseKeySpec(keySpec, null);
    }

    /** 从密钥规范字符串与自定义 {@link SecureRandom} 构建加密器。 */
    public static AesGcmEnvelopeCipher fromKeySpec(String keySpec, SecureRandom secureRandom) {
        Objects.requireNonNull(secureRandom, "secureRandom must not be null");
        return parseKeySpec(keySpec, secureRandom);
    }

    /** 从有序密钥映射构建加密器（首个条目作为当前加密版本；若使用无序 Map 请改用 {@link #of(String, Map)}）。 */
    public static AesGcmEnvelopeCipher of(Map<String, byte[]> keys) {
        return fromKeyMap(null, keys, null);
    }

    /** 从有序密钥映射与自定义 {@link SecureRandom} 构建加密器。 */
    public static AesGcmEnvelopeCipher of(Map<String, byte[]> keys, SecureRandom secureRandom) {
        Objects.requireNonNull(secureRandom, "secureRandom must not be null");
        return fromKeyMap(null, keys, secureRandom);
    }

    /** 从密钥映射构建加密器并显式指定当前加密版本（无需依赖 Map 迭代顺序）。 */
    public static AesGcmEnvelopeCipher of(String currentVersion, Map<String, byte[]> keys) {
        Objects.requireNonNull(currentVersion, "currentVersion must not be null");
        return fromKeyMap(currentVersion, keys, null);
    }

    /** 从密钥映射、显式当前版本与自定义 {@link SecureRandom} 构建加密器。 */
    public static AesGcmEnvelopeCipher of(String currentVersion, Map<String, byte[]> keys, SecureRandom secureRandom) {
        Objects.requireNonNull(currentVersion, "currentVersion must not be null");
        Objects.requireNonNull(secureRandom, "secureRandom must not be null");
        return fromKeyMap(currentVersion, keys, secureRandom);
    }

    // ---------- 状态查询与加解密操作 ----------

    /** 密钥环是否已配置可用。 */
    public boolean isConfigured() {
        return this.currentVersion != null;
    }

    /** 当前用于加密的主密钥版本；未配置时返回 {@code null}。 */
    public String currentVersion() {
        return this.currentVersion;
    }

    /** 已加载的全部密钥版本号（不可变有序集合，不暴露任何密钥材料）。 */
    public Set<String> keyVersions() {
        return this.keyRing.keySet();
    }

    /**
     * 加密明文字符串并输出信封文本。
     *
     * @param plaintext 明文字符串（非 {@code null}）
     * @param aad       附加认证数据（非 {@code null}；解密时必须传入相同值）
     * @return {@code {keyVersion}:{base64Payload}} 格式密文信封
     * @throws CryptoException 密钥环未配置或加密失败时抛出
     */
    public String encrypt(String plaintext, String aad) {
        Objects.requireNonNull(plaintext, "plaintext must not be null");
        Objects.requireNonNull(aad, "aad must not be null");
        return encryptBytes(plaintext.getBytes(StandardCharsets.UTF_8), aad.getBytes(StandardCharsets.UTF_8));
    }

    /**
     * 加密明文字节数组并输出信封文本。
     *
     * @param plaintext 明文字节数组（非 {@code null}）
     * @param aad       附加认证数据字节数组（非 {@code null}；解密时必须传入相同值）
     * @return {@code {keyVersion}:{base64Payload}} 格式密文信封
     * @throws CryptoException 密钥环未配置或加密失败时抛出
     */
    public String encryptBytes(byte[] plaintext, byte[] aad) {
        Objects.requireNonNull(plaintext, "plaintext must not be null");
        Objects.requireNonNull(aad, "aad must not be null");
        assertConfigured();

        // 生成全新随机 IV 并执行 AES-256-GCM 认证加密
        byte[] iv = new byte[IV_LENGTH];
        random().nextBytes(iv);
        byte[] cipherText = executeGcmCipher(Cipher.ENCRYPT_MODE, this.keyRing.get(this.currentVersion), iv, aad, plaintext);

        // 拼接 IV 与密文载荷并编码为版本化信封
        byte[] envelopeBytes = new byte[iv.length + cipherText.length];
        System.arraycopy(iv, 0, envelopeBytes, 0, iv.length);
        System.arraycopy(cipherText, 0, envelopeBytes, iv.length, cipherText.length);
        return this.currentVersion + ":" + Base64.getEncoder().encodeToString(envelopeBytes);
    }

    /**
     * 解密信封文本并返回 {@link SecretValue} 包装的明文。
     *
     * @param envelope 信封文本
     * @param aad      附加认证数据（必须与加密时一致）
     * @return {@link SecretValue} 包装的明文字符串
     * @throws CryptoException 密钥环未配置、信封非法、版本未知或认证解密失败时抛出
     */
    public SecretValue decrypt(String envelope, String aad) {
        Objects.requireNonNull(aad, "aad must not be null");
        byte[] plainBytes = decryptBytes(envelope, aad.getBytes(StandardCharsets.UTF_8));
        return SecretValue.of(new String(plainBytes, StandardCharsets.UTF_8));
    }

    /**
     * 解密信封文本并返回明文字节数组。
     *
     * @param envelope 信封文本
     * @param aad      附加认证数据字节数组（必须与加密时一致）
     * @return 解密后的明文字节数组
     * @throws CryptoException 密钥环未配置、信封非法、版本未知或认证解密失败时抛出
     */
    public byte[] decryptBytes(String envelope, byte[] aad) {
        Objects.requireNonNull(aad, "aad must not be null");
        assertConfigured();

        // 解析信封版本并查找对应密钥
        var parsedEnvelope = parseEnvelope(envelope);
        var secretKey = requireKeyForVersion(parsedEnvelope.keyVersion());

        // 解码并校验载荷长度
        byte[] rawPayload = decodeEnvelopePayload(parsedEnvelope.encodedPayload());

        // 拆分 IV 与密文执行 AES-GCM 认证解密
        byte[] iv = Arrays.copyOfRange(rawPayload, 0, IV_LENGTH);
        byte[] cipherText = Arrays.copyOfRange(rawPayload, IV_LENGTH, rawPayload.length);
        return executeGcmCipher(Cipher.DECRYPT_MODE, secretKey, iv, aad, cipherText);
    }

    // ---------- 内部解析与加解密辅助 ----------

    private void assertConfigured() {
        if (!isConfigured()) {
            throw new CryptoException(CryptoException.Reason.NOT_CONFIGURED, "Master key ring is not configured");
        }
    }

    private SecretKey requireKeyForVersion(String keyVersion) {
        SecretKey secretKey = this.keyRing.get(keyVersion);
        if (secretKey == null) {
            throw new CryptoException(
                    CryptoException.Reason.UNKNOWN_KEY_VERSION, "Unknown master key version: " + keyVersion);
        }
        return secretKey;
    }

    private static ParsedEnvelope parseEnvelope(String envelope) {
        if (envelope == null || envelope.isBlank()) {
            throw new CryptoException(CryptoException.Reason.INVALID_ENVELOPE, "Cipher envelope must not be blank");
        }
        int separatorIndex = envelope.indexOf(':');
        if (separatorIndex <= 0 || separatorIndex == envelope.length() - 1) {
            throw new CryptoException(CryptoException.Reason.INVALID_ENVELOPE, "Invalid cipher envelope format");
        }
        return new ParsedEnvelope(envelope.substring(0, separatorIndex), envelope.substring(separatorIndex + 1));
    }

    private static byte[] decodeEnvelopePayload(String encodedPayload) {
        final byte[] rawPayload;
        try {
            rawPayload = Base64.getDecoder().decode(encodedPayload);
        } catch (IllegalArgumentException ex) {
            throw new CryptoException(
                    CryptoException.Reason.INVALID_ENVELOPE, "Invalid Base64 in cipher envelope", ex);
        }
        if (rawPayload.length < MIN_ENVELOPE_BYTES) {
            throw new CryptoException(
                    CryptoException.Reason.INVALID_ENVELOPE,
                    "Cipher envelope payload too short (expected >= " + MIN_ENVELOPE_BYTES + " bytes)");
        }
        return rawPayload;
    }

    private static byte[] executeGcmCipher(int cipherMode, SecretKey secretKey, byte[] iv, byte[] aad, byte[] input) {
        try {
            var cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(cipherMode, secretKey, new GCMParameterSpec(TAG_BITS, iv));
            cipher.updateAAD(aad);
            return cipher.doFinal(input);
        } catch (GeneralSecurityException ex) {
            if (cipherMode == Cipher.ENCRYPT_MODE) {
                throw new CryptoException(CryptoException.Reason.ENCRYPTION_FAILED, "AES-GCM encryption failed", ex);
            }
            throw new CryptoException(CryptoException.Reason.DECRYPTION_FAILED, "AES-GCM decryption failed", ex);
        }
    }

    private SecureRandom random() {
        return this.customRandom != null
                ? this.customRandom
                : RANDOM_POOL[ThreadLocalRandom.current().nextInt(RANDOM_POOL_SIZE)];
    }

    private static AesGcmEnvelopeCipher parseKeySpec(String keySpec, SecureRandom customRandom) {
        if (keySpec == null || keySpec.isBlank()) {
            return new AesGcmEnvelopeCipher(Map.of(), null, customRandom);
        }

        Map<String, SecretKey> parsedKeyRing = new LinkedHashMap<>();
        String firstVersion = null;
        for (String rawEntry : keySpec.split(",")) {
            var trimmedEntry = rawEntry.strip();
            if (trimmedEntry.isEmpty()) {
                continue;
            }
            var parsedEntry = parseKeySpecEntry(trimmedEntry);
            if (parsedKeyRing.containsKey(parsedEntry.version())) {
                throw new IllegalArgumentException("Duplicate key version in key spec: " + parsedEntry.version());
            }
            parsedKeyRing.put(parsedEntry.version(), parsedEntry.secretKey());
            if (firstVersion == null) {
                firstVersion = parsedEntry.version();
            }
        }
        if (parsedKeyRing.isEmpty()) {
            throw new IllegalArgumentException("Key spec contains no valid key entries");
        }
        return new AesGcmEnvelopeCipher(parsedKeyRing, firstVersion, customRandom);
    }

    private static KeyRingEntry parseKeySpecEntry(String trimmedEntry) {
        int separatorIndex = trimmedEntry.indexOf(':');
        if (separatorIndex <= 0 || separatorIndex == trimmedEntry.length() - 1) {
            throw new IllegalArgumentException(
                    "Invalid key spec entry (expected {version}:{base64-32B}): " + trimmedEntry);
        }
        var version = validateVersion(trimmedEntry.substring(0, separatorIndex).strip());
        byte[] keyBytes = Base64.getDecoder().decode(trimmedEntry.substring(separatorIndex + 1).strip());
        try {
            if (keyBytes.length != KEY_BYTES) {
                throw new IllegalArgumentException(
                        "Key version '" + version + "' must be 32 bytes (AES-256), actual: " + keyBytes.length);
            }
            return new KeyRingEntry(version, new SecretKeySpec(keyBytes, "AES"));
        } finally {
            Arrays.fill(keyBytes, (byte) 0);
        }
    }

    private static AesGcmEnvelopeCipher fromKeyMap(String explicitCurrentVersion,
                                                   Map<String, byte[]> keys,
                                                   SecureRandom customRandom) {
        if (keys == null || keys.isEmpty()) {
            if (explicitCurrentVersion != null) {
                throw new IllegalArgumentException(
                        "Current version '" + explicitCurrentVersion + "' not found in empty key map");
            }
            return new AesGcmEnvelopeCipher(Map.of(), null, customRandom);
        }

        Map<String, SecretKey> parsedKeyRing = new LinkedHashMap<>(keys.size());
        String firstVersion = null;
        for (Map.Entry<String, byte[]> entry : keys.entrySet()) {
            var version = validateVersion(entry.getKey());
            byte[] keyBytes = entry.getValue();
            if (keyBytes == null || keyBytes.length != KEY_BYTES) {
                throw new IllegalArgumentException(
                        "Key version '" + version + "' must be 32 bytes (AES-256), actual: "
                                + (keyBytes == null ? 0 : keyBytes.length));
            }
            parsedKeyRing.put(version, new SecretKeySpec(keyBytes, "AES"));
            if (firstVersion == null) {
                firstVersion = version;
            }
        }

        var activeVersion = explicitCurrentVersion != null ? validateVersion(explicitCurrentVersion) : firstVersion;
        if (!parsedKeyRing.containsKey(activeVersion)) {
            throw new IllegalArgumentException("Current version '" + activeVersion + "' not found in key map");
        }
        return new AesGcmEnvelopeCipher(parsedKeyRing, activeVersion, customRandom);
    }

    private static String validateVersion(String version) {
        if (version == null || version.isBlank()) {
            throw new IllegalArgumentException("Key version must not be blank");
        }
        for (int i = 0; i < version.length(); i++) {
            char ch = version.charAt(i);
            if (ch == ':' || ch == ',' || Character.isWhitespace(ch)) {
                throw new IllegalArgumentException(
                        "Key version must not contain ':', ',' or whitespace: '" + version + "'");
            }
        }
        return version;
    }

    private record ParsedEnvelope(
            String keyVersion,        // 密文信封前缀密钥版本号
            String encodedPayload     // Base64 编码的 IV + 密文 + Tag 载荷
    ) {
    }

    private record KeyRingEntry(
            String version,           // 校验后的密钥版本号
            SecretKey secretKey       // 对应 AES-256 密钥对象
    ) {
    }
}
