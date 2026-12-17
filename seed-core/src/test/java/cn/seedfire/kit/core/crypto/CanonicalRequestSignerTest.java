package cn.seedfire.kit.core.crypto;

import java.nio.charset.StandardCharsets;

import cn.seedfire.kit.core.security.SecretValue;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * {@link CanonicalRequestSigner} 单元测试。
 */
class CanonicalRequestSignerTest {

    private final CanonicalRequestSigner signer = CanonicalRequestSigner.INSTANCE;

    @Test
    @DisplayName("6 行签名串按约定顺序拼接，方法名统一大写")
    void canonicalRequestLayout() {
        String canonical = signer.canonicalRequest("post", "/api/v1/weather/today", "b=2&a=1",
                "1796736000", "nonce-1", null);

        assertThat(canonical.split("\n", -1)).containsExactly(
                "POST", "/api/v1/weather/today", "a=1&b=2", "1796736000", "nonce-1",
                CanonicalRequestSigner.EMPTY_BODY_SHA256);
    }

    @Test
    @DisplayName("Query 规范化：按 (key, value) 字典序排序，空格编码为 %20 而非 +")
    void canonicalQueryEncodingAndSorting() {
        assertThat(signer.canonicalQuery("z=1&a=2&a=1")).isEqualTo("a=1&a=2&z=1");
        assertThat(signer.canonicalQuery("q=hello+world")).isEqualTo("q=hello%20world");
        assertThat(signer.canonicalQuery("q=hello%20world")).isEqualTo("q=hello%20world");
        assertThat(signer.canonicalQuery("")).isEmpty();
        assertThat(signer.canonicalQuery(null)).isEmpty();
    }

    @Test
    @DisplayName("RFC 3986 非保留字符不编码，特殊与中文字符按 UTF-8 百分号编码")
    void rfc3986Encoding() {
        assertThat(signer.canonicalQuery("k=a-b._~")).isEqualTo("k=a-b._~");
        assertThat(signer.canonicalQuery("k=%E4%B8%AD%E6%96%87")).isEqualTo("k=%E4%B8%AD%E6%96%87");
        assertThat(signer.canonicalQuery("k=a/b?c")).isEqualTo("k=a%2Fb%3Fc");
    }

    @Test
    @DisplayName("非法百分号编码与非法 UTF-8 字节（%FF）均抛出 CryptoException(INVALID_ENCODING)")
    void invalidPercentEncodingThrowsCryptoException() {
        assertThatThrownBy(() -> signer.canonicalQuery("k=%ZZ"))
                .isInstanceOf(CryptoException.class)
                .extracting(ex -> ((CryptoException) ex).reason())
                .isEqualTo(CryptoException.Reason.INVALID_ENCODING);
        assertThatThrownBy(() -> signer.canonicalQuery("k=%F"))
                .isInstanceOf(CryptoException.class)
                .extracting(ex -> ((CryptoException) ex).reason())
                .isEqualTo(CryptoException.Reason.INVALID_ENCODING);
        assertThatThrownBy(() -> signer.canonicalQuery("k=%FF"))
                .isInstanceOf(CryptoException.class)
                .extracting(ex -> ((CryptoException) ex).reason())
                .isEqualTo(CryptoException.Reason.INVALID_ENCODING);
    }

    @Test
    @DisplayName("签名与常量时间验签支持 String 与 SecretValue，空密钥安全拦截")
    void signAndVerifyWithSecretValueAndEmptyKeyGuard() {
        String canonical = signer.canonicalRequest("GET", "/x", "", "1", "n", null);
        SecretValue secret = SecretValue.of("test-plain-secret");
        String signature = signer.sign(secret, canonical);

        assertThat(signature).hasSize(64).matches("[0-9a-f]{64}");
        assertThat(signer.verify(secret, canonical, signature)).isTrue();
        assertThat(signer.verify("test-plain-secret", canonical, signature.toUpperCase())).isTrue();
        assertThat(signer.verify("wrong-secret", canonical, signature)).isFalse();
        assertThat(signer.verify("", canonical, signature)).isFalse();
        assertThat(signer.verify(SecretValue.of(""), canonical, signature)).isFalse();
        assertThat(signer.verify("test-plain-secret", canonical, "deadbeef")).isFalse();
        assertThat(signer.verify("test-plain-secret", canonical, null)).isFalse();

        assertThatThrownBy(() -> signer.sign("", canonical))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    @DisplayName("空 Body 返回标准空串 SHA-256，非空 Body 哈希精确匹配")
    void sha256Hex() {
        assertThat(signer.sha256Hex(new byte[0])).isEqualTo(CanonicalRequestSigner.EMPTY_BODY_SHA256);
        assertThat(signer.sha256Hex(null)).isEqualTo(CanonicalRequestSigner.EMPTY_BODY_SHA256);
        assertThat(signer.sha256Hex("abc".getBytes(StandardCharsets.UTF_8)))
                .isEqualTo("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }
}
