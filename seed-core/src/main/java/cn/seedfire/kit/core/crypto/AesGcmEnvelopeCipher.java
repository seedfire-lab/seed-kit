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

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import cn.seedfire.kit.core.security.SecretValue;

/**
 * AES-256-GCM 多版本密钥环信封加解密器。
 *
 * <p><b>信封格式</b>：
 * <pre>{@code {keyVersion}:{base64(iv_12B || ciphertext || gcmTag_16B)}}</pre>
 * 固定使用 12 字节随机 IV 与 128-bit GCM 认证标签。
 *
 * <p><b>安全契约</b>：
 * <ul>
 *   <li>每次加密生成全新随机 IV，禁止复用同一 (Key, IV) 对；</li>
 *   <li>支持强绑定 AAD（附加认证数据，如业务记录主键/编码），防止密文被跨行替换；</li>
 *   <li>密钥环按插入顺序维护：首个版本用于新数据加密，历史版本用于平滑解密轮换；</li>
 *   <li>解密文本默认返回 {@link SecretValue}，降低明文在日志或对象 {@code toString()} 中泄露的风险。</li>
 * </ul>
 */
public final class AesGcmEnvelopeCipher {

    private static final String TRANSFORMATION = "AES/GCM/NoPadding";
    private static final int IV_LENGTH = 12;
    private static final int TAG_BITS = 128;
    private static final int KEY_BYTES = 32;

    private final SecureRandom secureRandom;
    private final Map<String, SecretKey> keyRing;
    private final String currentVersion;

    private AesGcmEnvelopeCipher(Map<String, SecretKey> keyRing, String currentVersion, SecureRandom secureRandom) {
        this.keyRing = Collections.unmodifiableMap(keyRing);
        this.currentVersion = currentVersion;
        this.secureRandom = Objects.requireNonNull(secureRandom, "secureRandom must not be null");
    }

    /**
     * 从逗号分隔的密钥规范字符串构建加密器。
     *
     * <p>格式示例：{@code v2:<base64-32B>,v1:<base64-32B>}（首个版本作为当前加密版本）。
     * 若入参为 {@code null} 或空白，返回未配置状态的实例（{@link #isConfigured()} 为 {@code false}，
     * 调用加解密将 fail-closed 抛出 {@link CryptoException}）。
     *
     * @throws IllegalArgumentException 密钥条目格式错误、Base64 非法或解码长度非 32 字节时抛出
     */
    public static AesGcmEnvelopeCipher fromKeySpec(String keySpec) {
        return fromKeySpec(keySpec, new SecureRandom());
    }

    /**
     * 从密钥规范字符串与自定义 {@link SecureRandom} 构建加密器。
     */
    public static AesGcmEnvelopeCipher fromKeySpec(String keySpec, SecureRandom secureRandom) {
        Objects.requireNonNull(secureRandom, "secureRandom must not be null");
        if (keySpec == null || keySpec.isBlank()) {
            return new AesGcmEnvelopeCipher(Map.of(), null, secureRandom);
        }
        Map<String, SecretKey> parsed = new LinkedHashMap<>();
        String first = null;
        for (String entry : keySpec.split(",")) {
            String trimmed = entry.trim();
            if (trimmed.isEmpty()) {
                continue;
            }
            int idx = trimmed.indexOf(':');
            if (idx <= 0 || idx == trimmed.length() - 1) {
                throw new IllegalArgumentException(
                        "Invalid key spec entry (expected {version}:{base64-32B}): " + trimmed);
            }
            String version = trimmed.substring(0, idx).trim();
            if (version.isEmpty()) {
                throw new IllegalArgumentException("Key version must not be blank");
            }
            byte[] keyBytes = Base64.getDecoder().decode(trimmed.substring(idx + 1).trim());
            if (keyBytes.length != KEY_BYTES) {
                throw new IllegalArgumentException(
                        "Key version '" + version + "' must be 32 bytes (AES-256), actual: " + keyBytes.length);
            }
            parsed.put(version, new SecretKeySpec(keyBytes, "AES"));
            if (first == null) {
                first = version;
            }
        }
        return new AesGcmEnvelopeCipher(parsed, first, secureRandom);
    }

    /**
     * 从有序密钥映射构建加密器（首个条目作为当前加密版本）。
     */
    public static AesGcmEnvelopeCipher of(Map<String, byte[]> keys) {
        return of(keys, new SecureRandom());
    }

    /**
     * 从有序密钥映射与自定义 {@link SecureRandom} 构建加密器。
     */
    public static AesGcmEnvelopeCipher of(Map<String, byte[]> keys, SecureRandom secureRandom) {
        Objects.requireNonNull(secureRandom, "secureRandom must not be null");
        if (keys == null || keys.isEmpty()) {
            return new AesGcmEnvelopeCipher(Map.of(), null, secureRandom);
        }
        Map<String, SecretKey> parsed = new LinkedHashMap<>(keys.size());
        String first = null;
        for (Map.Entry<String, byte[]> entry : keys.entrySet()) {
            String version = entry.getKey();
            byte[] keyBytes = entry.getValue();
            if (version == null || version.isBlank()) {
                throw new IllegalArgumentException("Key version must not be blank");
            }
            if (keyBytes == null || keyBytes.length != KEY_BYTES) {
                throw new IllegalArgumentException(
                        "Key version '" + version + "' must be 32 bytes (AES-256), actual: "
                                + (keyBytes == null ? 0 : keyBytes.length));
            }
            parsed.put(version, new SecretKeySpec(keyBytes.clone(), "AES"));
            if (first == null) {
                first = version;
            }
        }
        return new AesGcmEnvelopeCipher(parsed, first, secureRandom);
    }

    /** 密钥环是否已配置可用。 */
    public boolean isConfigured() {
        return currentVersion != null;
    }

    /** 当前用于加密的主密钥版本；未配置时返回 {@code null}。 */
    public String currentVersion() {
        return currentVersion;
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
            secureRandom.nextBytes(iv);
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
        try {
            byte[] raw = Base64.getDecoder().decode(envelope.substring(idx + 1));
            if (raw.length <= IV_LENGTH) {
                throw new CryptoException(CryptoException.Reason.INVALID_ENVELOPE, "Cipher envelope payload too short");
            }
            byte[] iv = Arrays.copyOfRange(raw, 0, IV_LENGTH);
            byte[] cipherText = Arrays.copyOfRange(raw, IV_LENGTH, raw.length);

            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, iv));
            cipher.updateAAD(aad);
            return cipher.doFinal(cipherText);
        } catch (CryptoException ex) {
            throw ex;
        } catch (IllegalArgumentException | GeneralSecurityException ex) {
            throw new CryptoException(CryptoException.Reason.DECRYPTION_FAILED, "AES-GCM decryption failed", ex);
        }
    }
}
