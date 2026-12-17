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

    private static final String TRANSFORMATION = "AES/GCM/NoPadding";
    private static final int IV_LENGTH = 12;
    private static final int TAG_BITS = 128;
    private static final int TAG_BYTES = TAG_BITS / 8;
    private static final int MIN_ENVELOPE_BYTES = IV_LENGTH + TAG_BYTES;
    private static final int KEY_BYTES = 32;
    private static final int RANDOM_POOL_SIZE = 16;

    private static final SecureRandom[] RANDOM_POOL = new SecureRandom[RANDOM_POOL_SIZE];

    static {
        for (int i = 0; i < RANDOM_POOL_SIZE; i++) {
            RANDOM_POOL[i] = new SecureRandom();
        }
    }

    private final SecureRandom customRandom;
    private final Map<String, SecretKey> keyRing;
    private final String currentVersion;

    private AesGcmEnvelopeCipher(Map<String, SecretKey> keyRing, String currentVersion, SecureRandom customRandom) {
        this.keyRing = Collections.unmodifiableMap(keyRing);
        this.currentVersion = currentVersion;
        this.customRandom = customRandom;
    }

    /**
     * 从逗号分隔的密钥规范字符串构建加密器。
     *
     * <p>格式示例：{@code v2:<base64-32B>,v1:<base64-32B>}（首个版本作为当前加密版本，条目两侧空白会自动剥离）。
     * 若入参为 {@code null} 或纯空白，返回未配置状态的实例（{@link #isConfigured()} 为 {@code false}，
     * 调用加解密将 fail-closed 抛出 {@link CryptoException}）；若非空白但不含任何有效条目（如 {@code " , "}），
     * 将直接抛出 {@link IllegalArgumentException} 快速暴露配置错误。
     *
     * @throws IllegalArgumentException 密钥条目格式错误、无有效条目、版本号非法或重复、Base64 非法或解码长度非 32 字节时抛出
     */
    public static AesGcmEnvelopeCipher fromKeySpec(String keySpec) {
        return parseKeySpec(keySpec, null);
    }

    /**
     * 从密钥规范字符串与自定义 {@link SecureRandom} 构建加密器。
     */
    public static AesGcmEnvelopeCipher fromKeySpec(String keySpec, SecureRandom secureRandom) {
        Objects.requireNonNull(secureRandom, "secureRandom must not be null");
        return parseKeySpec(keySpec, secureRandom);
    }

    /**
     * 从有序密钥映射构建加密器（首个条目作为当前加密版本；若使用无序 Map 请改用 {@link #of(String, Map)}）。
     */
    public static AesGcmEnvelopeCipher of(Map<String, byte[]> keys) {
        return fromKeyMap(null, keys, null);
    }

    /**
     * 从有序密钥映射与自定义 {@link SecureRandom} 构建加密器。
     */
    public static AesGcmEnvelopeCipher of(Map<String, byte[]> keys, SecureRandom secureRandom) {
        Objects.requireNonNull(secureRandom, "secureRandom must not be null");
        return fromKeyMap(null, keys, secureRandom);
    }

    /**
     * 从密钥映射构建加密器并显式指定当前加密版本（无需依赖 Map 迭代顺序）。
     */
    public static AesGcmEnvelopeCipher of(String currentVersion, Map<String, byte[]> keys) {
        Objects.requireNonNull(currentVersion, "currentVersion must not be null");
        return fromKeyMap(currentVersion, keys, null);
    }

    /**
     * 从密钥映射、显式当前版本与自定义 {@link SecureRandom} 构建加密器。
     */
    public static AesGcmEnvelopeCipher of(String currentVersion, Map<String, byte[]> keys, SecureRandom secureRandom) {
        Objects.requireNonNull(currentVersion, "currentVersion must not be null");
        Objects.requireNonNull(secureRandom, "secureRandom must not be null");
        return fromKeyMap(currentVersion, keys, secureRandom);
    }

    private static AesGcmEnvelopeCipher parseKeySpec(String keySpec, SecureRandom customRandom) {
        if (keySpec == null || keySpec.isBlank()) {
            return new AesGcmEnvelopeCipher(Map.of(), null, customRandom);
        }
        Map<String, SecretKey> parsed = new LinkedHashMap<>();
        String first = null;
        for (String entry : keySpec.split(",")) {
            String trimmed = entry.strip();
            if (trimmed.isEmpty()) {
                continue;
            }
            int idx = trimmed.indexOf(':');
            if (idx <= 0 || idx == trimmed.length() - 1) {
                throw new IllegalArgumentException(
                        "Invalid key spec entry (expected {version}:{base64-32B}): " + trimmed);
            }
            String version = validateVersion(trimmed.substring(0, idx).strip());
            if (parsed.containsKey(version)) {
                throw new IllegalArgumentException("Duplicate key version in key spec: " + version);
            }
            byte[] keyBytes = Base64.getDecoder().decode(trimmed.substring(idx + 1).strip());
            try {
                if (keyBytes.length != KEY_BYTES) {
                    throw new IllegalArgumentException(
                            "Key version '" + version + "' must be 32 bytes (AES-256), actual: " + keyBytes.length);
                }
                parsed.put(version, new SecretKeySpec(keyBytes, "AES"));
            } finally {
                Arrays.fill(keyBytes, (byte) 0);
            }
            if (first == null) {
                first = version;
            }
        }
        if (parsed.isEmpty()) {
            throw new IllegalArgumentException("Key spec contains no valid key entries");
        }
        return new AesGcmEnvelopeCipher(parsed, first, customRandom);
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
        Map<String, SecretKey> parsed = new LinkedHashMap<>(keys.size());
        String first = null;
        for (Map.Entry<String, byte[]> entry : keys.entrySet()) {
            String version = validateVersion(entry.getKey());
            byte[] keyBytes = entry.getValue();
            if (keyBytes == null || keyBytes.length != KEY_BYTES) {
                throw new IllegalArgumentException(
                        "Key version '" + version + "' must be 32 bytes (AES-256), actual: "
                                + (keyBytes == null ? 0 : keyBytes.length));
            }
            parsed.put(version, new SecretKeySpec(keyBytes, "AES"));
            if (first == null) {
                first = version;
            }
        }
        String activeVersion = explicitCurrentVersion != null ? validateVersion(explicitCurrentVersion) : first;
        if (!parsed.containsKey(activeVersion)) {
            throw new IllegalArgumentException("Current version '" + activeVersion + "' not found in key map");
        }
        return new AesGcmEnvelopeCipher(parsed, activeVersion, customRandom);
    }

    private static String validateVersion(String version) {
        if (version == null || version.isBlank()) {
            throw new IllegalArgumentException("Key version must not be blank");
        }
        for (int i = 0; i < version.length(); i++) {
            char c = version.charAt(i);
            if (c == ':' || c == ',' || Character.isWhitespace(c)) {
                throw new IllegalArgumentException(
                        "Key version must not contain ':', ',' or whitespace: '" + version + "'");
            }
        }
        return version;
    }

    /** 密钥环是否已配置可用。 */
    public boolean isConfigured() {
        return currentVersion != null;
    }

    /** 当前用于加密的主密钥版本；未配置时返回 {@code null}。 */
    public String currentVersion() {
        return currentVersion;
    }

    /** 已加载的全部密钥版本号（不可变有序集合，不暴露任何密钥材料）。 */
    public Set<String> keyVersions() {
        return keyRing.keySet();
    }

    /**
     * 加密明文字符串并输出信封文本。
     *
     * @param plaintext 明文字符串（非 null）
     * @param aad       附加认证数据（非 null；解密时必须传入相同值）
     */
    public String encrypt(String plaintext, String aad) {
        Objects.requireNonNull(plaintext, "plaintext must not be null");
        Objects.requireNonNull(aad, "aad must not be null");
        return encryptBytes(plaintext.getBytes(StandardCharsets.UTF_8), aad.getBytes(StandardCharsets.UTF_8));
    }

    /**
     * 加密明文字节数组并输出信封文本。
     */
    public String encryptBytes(byte[] plaintext, byte[] aad) {
        Objects.requireNonNull(plaintext, "plaintext must not be null");
        Objects.requireNonNull(aad, "aad must not be null");
        if (!isConfigured()) {
            throw new CryptoException(CryptoException.Reason.NOT_CONFIGURED, "Master key ring is not configured");
        }
        try {
            byte[] iv = new byte[IV_LENGTH];
            random().nextBytes(iv);
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.ENCRYPT_MODE, keyRing.get(currentVersion), new GCMParameterSpec(TAG_BITS, iv));
            cipher.updateAAD(aad);
            byte[] cipherText = cipher.doFinal(plaintext);

            byte[] envelope = new byte[iv.length + cipherText.length];
            System.arraycopy(iv, 0, envelope, 0, iv.length);
            System.arraycopy(cipherText, 0, envelope, iv.length, cipherText.length);
            return currentVersion + ":" + Base64.getEncoder().encodeToString(envelope);
        } catch (GeneralSecurityException ex) {
            throw new CryptoException(CryptoException.Reason.ENCRYPTION_FAILED, "AES-GCM encryption failed", ex);
        }
    }

    /**
     * 解密信封文本并返回 {@link SecretValue} 包装的明文。
     *
     * @param envelope 信封文本
     * @param aad      附加认证数据（必须与加密时一致）
     */
    public SecretValue decrypt(String envelope, String aad) {
        Objects.requireNonNull(aad, "aad must not be null");
        byte[] plainBytes = decryptBytes(envelope, aad.getBytes(StandardCharsets.UTF_8));
        return SecretValue.of(new String(plainBytes, StandardCharsets.UTF_8));
    }

    /**
     * 解密信封文本并返回明文字节数组。
     */
    public byte[] decryptBytes(String envelope, byte[] aad) {
        Objects.requireNonNull(aad, "aad must not be null");
        if (!isConfigured()) {
            throw new CryptoException(CryptoException.Reason.NOT_CONFIGURED, "Master key ring is not configured");
        }
        if (envelope == null || envelope.isBlank()) {
            throw new CryptoException(CryptoException.Reason.INVALID_ENVELOPE, "Cipher envelope must not be blank");
        }
        int idx = envelope.indexOf(':');
        if (idx <= 0 || idx == envelope.length() - 1) {
            throw new CryptoException(CryptoException.Reason.INVALID_ENVELOPE, "Invalid cipher envelope format");
        }
        String version = envelope.substring(0, idx);
        SecretKey key = keyRing.get(version);
        if (key == null) {
            throw new CryptoException(
                    CryptoException.Reason.UNKNOWN_KEY_VERSION, "Unknown master key version: " + version);
        }
        final byte[] raw;
        try {
            raw = Base64.getDecoder().decode(envelope.substring(idx + 1));
        } catch (IllegalArgumentException ex) {
            throw new CryptoException(
                    CryptoException.Reason.INVALID_ENVELOPE, "Invalid Base64 in cipher envelope", ex);
        }
        if (raw.length < MIN_ENVELOPE_BYTES) {
            throw new CryptoException(
                    CryptoException.Reason.INVALID_ENVELOPE,
                    "Cipher envelope payload too short (expected >= " + MIN_ENVELOPE_BYTES + " bytes)");
        }
        try {
            byte[] iv = Arrays.copyOfRange(raw, 0, IV_LENGTH);
            byte[] cipherText = Arrays.copyOfRange(raw, IV_LENGTH, raw.length);

            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, iv));
            cipher.updateAAD(aad);
            return cipher.doFinal(cipherText);
        } catch (GeneralSecurityException ex) {
            throw new CryptoException(CryptoException.Reason.DECRYPTION_FAILED, "AES-GCM decryption failed", ex);
        }
    }

    private SecureRandom random() {
        return customRandom != null
                ? customRandom
                : RANDOM_POOL[ThreadLocalRandom.current().nextInt(RANDOM_POOL_SIZE)];
    }
}
