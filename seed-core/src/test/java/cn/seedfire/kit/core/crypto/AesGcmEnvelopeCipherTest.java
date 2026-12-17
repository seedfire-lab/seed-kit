package cn.seedfire.kit.core.crypto;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * {@link AesGcmEnvelopeCipher} 单元测试（使用固定测试密钥，仅用于单元测试）。
 */
class AesGcmEnvelopeCipherTest {

    // TEST ONLY - 固定测试密钥，严禁用于生产环境
    private static final byte[] RAW_KEY_V1 = "0123456789abcdef0123456789abcdef".getBytes(StandardCharsets.UTF_8);
    private static final byte[] RAW_KEY_V2 = "fedcba9876543210fedcba9876543210".getBytes(StandardCharsets.UTF_8);
    private static final String KEY_V1 = Base64.getEncoder().encodeToString(RAW_KEY_V1);
    private static final String KEY_V2 = Base64.getEncoder().encodeToString(RAW_KEY_V2);

    @Test
    @DisplayName("加解密可往返（含空明文），信封格式为 {version}:{base64} 且每次 IV 随机不同")
    void roundTripAndRandomIv() {
        AesGcmEnvelopeCipher cipher = AesGcmEnvelopeCipher.fromKeySpec("v1:" + KEY_V1);
        assertThat(cipher.isConfigured()).isTrue();
        assertThat(cipher.currentVersion()).isEqualTo("v1");
        assertThat(cipher.keyVersions()).containsExactly("v1");

        String e1 = cipher.encrypt("test-plaintext-secret", "row-a");
        String e2 = cipher.encrypt("test-plaintext-secret", "row-a");

        assertThat(e1).startsWith("v1:");
        assertThat(e1).isNotEqualTo(e2);
        assertThat(cipher.decrypt(e1, "row-a").expose()).isEqualTo("test-plaintext-secret");
        assertThat(cipher.decrypt(e2, "row-a").toString()).isEqualTo("[REDACTED]");

        String emptyEnv = cipher.encrypt("", "row-empty");
        assertThat(cipher.decrypt(emptyEnv, "row-empty").expose()).isEmpty();
    }

    @Test
    @DisplayName("AAD 不匹配（跨行密文替换）必须抛出 DECRYPTION_FAILED")
    void aadMismatchFails() {
        AesGcmEnvelopeCipher cipher = AesGcmEnvelopeCipher.fromKeySpec("v1:" + KEY_V1);
        String envelope = cipher.encrypt("test-secret", "row-a");

        assertThatThrownBy(() -> cipher.decrypt(envelope, "row-b"))
                .isInstanceOf(CryptoException.class)
                .extracting(ex -> ((CryptoException) ex).reason())
                .isEqualTo(CryptoException.Reason.DECRYPTION_FAILED);
    }

    @Test
    @DisplayName("密文或认证标签被篡改必须解密失败")
    void tamperedCipherTextFails() {
        AesGcmEnvelopeCipher cipher = AesGcmEnvelopeCipher.fromKeySpec("v1:" + KEY_V1);
        String envelope = cipher.encrypt("test-secret", "row-a");
        String base64 = envelope.substring(envelope.indexOf(':') + 1);
        byte[] raw = Base64.getDecoder().decode(base64);
        raw[raw.length - 1] ^= 0x01;
        String tampered = "v1:" + Base64.getEncoder().encodeToString(raw);

        assertThatThrownBy(() -> cipher.decrypt(tampered, "row-a"))
                .isInstanceOf(CryptoException.class)
                .extracting(ex -> ((CryptoException) ex).reason())
                .isEqualTo(CryptoException.Reason.DECRYPTION_FAILED);
    }

    @Test
    @DisplayName("多版本密钥环与显式 currentVersion 工厂")
    void keyRingRotationAndExplicitVersion() {
        AesGcmEnvelopeCipher oldCipher = AesGcmEnvelopeCipher.fromKeySpec("v1:" + KEY_V1);
        String legacy = oldCipher.encrypt("legacy-secret", "acc-1");

        AesGcmEnvelopeCipher rotated = AesGcmEnvelopeCipher.fromKeySpec("v2:" + KEY_V2 + ",v1:" + KEY_V1);
        assertThat(rotated.currentVersion()).isEqualTo("v2");
        assertThat(rotated.keyVersions()).containsExactly("v2", "v1");
        assertThat(rotated.encrypt("new-secret", "acc-1")).startsWith("v2:");
        assertThat(rotated.decrypt(legacy, "acc-1").expose()).isEqualTo("legacy-secret");

        // 无序 HashMap + 显式指定 currentVersion
        Map<String, byte[]> unordered = new HashMap<>();
        unordered.put("v1", RAW_KEY_V1);
        unordered.put("v2", RAW_KEY_V2);
        AesGcmEnvelopeCipher explicit = AesGcmEnvelopeCipher.of("v2", unordered);
        assertThat(explicit.currentVersion()).isEqualTo("v2");
        assertThat(explicit.decrypt(legacy, "acc-1").expose()).isEqualTo("legacy-secret");
    }

    @Test
    @DisplayName("支持从 Map<String, byte[]> 构建并防御性隔离原字节数组")
    void mapFactoryAndDefensiveCopy() {
        byte[] mutable = RAW_KEY_V1.clone();
        Map<String, byte[]> keys = new LinkedHashMap<>();
        keys.put("k1", mutable);
        AesGcmEnvelopeCipher cipher = AesGcmEnvelopeCipher.of(keys);

        java.util.Arrays.fill(mutable, (byte) 0);
        String env = cipher.encrypt("hello", "aad");
        assertThat(cipher.decrypt(env, "aad").expose()).isEqualTo("hello");
    }

    @Test
    @DisplayName("未知密钥版本、非法 Base64 与过短信封（< 28B）返回准确 Reason")
    void invalidEnvelopeAndUnknownVersion() {
        AesGcmEnvelopeCipher cipher = AesGcmEnvelopeCipher.fromKeySpec("v1:" + KEY_V1);

        assertThatThrownBy(() -> cipher.decrypt("v9:AAAA", "a"))
                .isInstanceOf(CryptoException.class)
                .extracting(ex -> ((CryptoException) ex).reason())
                .isEqualTo(CryptoException.Reason.UNKNOWN_KEY_VERSION);
        assertThatThrownBy(() -> cipher.decrypt("no-colon", "a"))
                .isInstanceOf(CryptoException.class)
                .extracting(ex -> ((CryptoException) ex).reason())
                .isEqualTo(CryptoException.Reason.INVALID_ENVELOPE);
        assertThatThrownBy(() -> cipher.decrypt("v1:!!!not-base64!!!", "a"))
                .isInstanceOf(CryptoException.class)
                .extracting(ex -> ((CryptoException) ex).reason())
                .isEqualTo(CryptoException.Reason.INVALID_ENVELOPE);
        assertThatThrownBy(() -> cipher.decrypt(null, "a"))
                .isInstanceOf(CryptoException.class)
                .extracting(ex -> ((CryptoException) ex).reason())
                .isEqualTo(CryptoException.Reason.INVALID_ENVELOPE);
        assertThatThrownBy(() -> cipher.decrypt("v1:" + Base64.getEncoder().encodeToString(new byte[27]), "a"))
                .isInstanceOf(CryptoException.class)
                .extracting(ex -> ((CryptoException) ex).reason())
                .isEqualTo(CryptoException.Reason.INVALID_ENVELOPE);
    }

    @Test
    @DisplayName("未配置主密钥时 fail-closed 抛出 NOT_CONFIGURED")
    void notConfigured() {
        AesGcmEnvelopeCipher cipher = AesGcmEnvelopeCipher.fromKeySpec("");
        assertThat(cipher.isConfigured()).isFalse();
        assertThat(cipher.currentVersion()).isNull();

        assertThatThrownBy(() -> cipher.encrypt("x", "a"))
                .isInstanceOf(CryptoException.class)
                .extracting(ex -> ((CryptoException) ex).reason())
                .isEqualTo(CryptoException.Reason.NOT_CONFIGURED);
        assertThatThrownBy(() -> cipher.decrypt("v1:AAAA", "a"))
                .isInstanceOf(CryptoException.class)
                .extracting(ex -> ((CryptoException) ex).reason())
                .isEqualTo(CryptoException.Reason.NOT_CONFIGURED);
    }

    @Test
    @DisplayName("仅分隔符、重复版本号、含空白/冒号版本号或非法密钥长度均快速失败")
    void invalidKeySpecAndDuplicateVersions() {
        String shortKey = Base64.getEncoder().encodeToString("short".getBytes(StandardCharsets.UTF_8));
        assertThatThrownBy(() -> AesGcmEnvelopeCipher.fromKeySpec(" , "))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> AesGcmEnvelopeCipher.fromKeySpec("v1:" + shortKey))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> AesGcmEnvelopeCipher.fromKeySpec("missing-colon"))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> AesGcmEnvelopeCipher.fromKeySpec("v1:" + KEY_V1 + ",v1:" + KEY_V2))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("Duplicate key version");
        assertThatThrownBy(() -> AesGcmEnvelopeCipher.of(Map.of("v1:bad", RAW_KEY_V1)))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> AesGcmEnvelopeCipher.of(Map.of(" v1 ", RAW_KEY_V1)))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> AesGcmEnvelopeCipher.of("v9", Map.of("v1", RAW_KEY_V1)))
                .isInstanceOf(IllegalArgumentException.class);
    }
}
