package cn.seedfire.kit.web.signature;

import java.io.IOException;
import java.net.URI;
import java.time.Clock;
import java.util.Objects;
import java.util.function.Supplier;

import org.springframework.http.HttpRequest;
import org.springframework.http.client.ClientHttpRequestExecution;
import org.springframework.http.client.ClientHttpRequestInterceptor;
import org.springframework.http.client.ClientHttpResponse;

import cn.seedfire.kit.core.crypto.CanonicalRequestSigner;
import cn.seedfire.kit.core.crypto.SeedSignatureHeaders;
import cn.seedfire.kit.core.id.Ulid;
import cn.seedfire.kit.core.security.SecretValue;

/**
 * {@code RestClient} / {@code @HttpExchange} 开放 API 出站 AK/SK 自动签名拦截器。
 *
 * <p>与 {@link cn.seedfire.kit.web.trace.TraceIdClientHttpRequestInterceptor} 完全正交（6 行签名串不含 {@code X-Trace-Id}），
 * 两者可任意顺序共存；本类不默认全局自动装配，由业务方在构建目标服务专用 {@code RestClient} 时显式挂载。
 *
 * <p><b>路径归一化</b>：当请求 {@link URI#getRawPath()} 为 {@code null} 或空串时自动归一化为 {@code "/"}，
 * 确保与服务端 {@code request.getRequestURI()} 严格一致。
 */
public class SeedSignatureClientHttpRequestInterceptor implements ClientHttpRequestInterceptor {

    private final String appKey;                              // 出站应用标识（AK）
    private final Supplier<SecretValue> secretKeySupplier;    // 动态私钥提供器（支持运行期密钥轮换）
    private final SeedSignatureHeaders headers;               // 签名协议头契约
    private final Clock clock;                                // UTC 时钟源
    private final Supplier<String> internalActorSupplier;     // 可选：动态提供 X-Seed-Internal-Actor 审计操作人头值

    /** 使用静态密钥与标准默认签名头/UTC 时钟创建出站签名拦截器。 */
    public SeedSignatureClientHttpRequestInterceptor(String appKey, SecretValue secretKey) {
        this(appKey, secretKey, SeedSignatureHeaders.DEFAULTS, Clock.systemUTC());
    }

    /** 使用静态密钥与自定义签名头/时钟创建出站签名拦截器。 */
    public SeedSignatureClientHttpRequestInterceptor(String appKey,
                                                     SecretValue secretKey,
                                                     SeedSignatureHeaders headers,
                                                     Clock clock) {
        this(appKey, validateStaticSecret(secretKey), headers, clock, null);
    }

    /**
     * 使用动态密钥提供器创建出站签名拦截器（适用于支持运行期密钥轮换的场景）。
     *
     * @param appKey            应用标识（非空白）
     * @param secretKeySupplier 每次请求动态获取私钥的提供器（不可为 {@code null}，返回值不可为空）
     * @param headers           签名请求头契约（为 {@code null} 时使用 {@link SeedSignatureHeaders#DEFAULTS}）
     * @param clock             时钟（为 {@code null} 时使用 {@link Clock#systemUTC()}）
     */
    public SeedSignatureClientHttpRequestInterceptor(String appKey,
                                                     Supplier<SecretValue> secretKeySupplier,
                                                     SeedSignatureHeaders headers,
                                                     Clock clock) {
        this(appKey, secretKeySupplier, headers, clock, null);
    }

    /**
     * 使用动态密钥与可选审计操作人提供器创建出站签名拦截器（支持自动透传 {@code X-Seed-Internal-Actor}）。
     *
     * <p>仅当 {@code internalActorSupplier} 返回非空白字符串且请求未显式设置该头时写入；
     * 返回 {@code null}（如匿名态）时省略该头，严禁写入 {@code "anonymous"}。
     *
     * @param appKey                应用标识（非空白）
     * @param secretKeySupplier     每次请求动态获取私钥的提供器（不可为 {@code null}，返回值不可为空）
     * @param headers               签名请求头契约（为 {@code null} 时使用 {@link SeedSignatureHeaders#DEFAULTS}）
     * @param clock                 时钟（为 {@code null} 时使用 {@link Clock#systemUTC()}）
     * @param internalActorSupplier 可选审计操作人提供器（可为 {@code null}）
     * @since 0.5.3
     */
    public SeedSignatureClientHttpRequestInterceptor(String appKey,
                                                     Supplier<SecretValue> secretKeySupplier,
                                                     SeedSignatureHeaders headers,
                                                     Clock clock,
                                                     Supplier<String> internalActorSupplier) {
        if (appKey == null || appKey.isBlank()) {
            throw new IllegalArgumentException("appKey must not be blank");
        }
        this.appKey = appKey.strip();
        this.secretKeySupplier = Objects.requireNonNull(secretKeySupplier, "secretKeySupplier must not be null");
        this.headers = headers == null ? SeedSignatureHeaders.DEFAULTS : headers;
        this.clock = clock == null ? Clock.systemUTC() : clock;
        this.internalActorSupplier = internalActorSupplier;
    }

    @Override
    public ClientHttpResponse intercept(HttpRequest request,
                                        byte[] body,
                                        ClientHttpRequestExecution execution) throws IOException {
        SecretValue secretKey = this.secretKeySupplier.get();
        if (secretKey == null || secretKey.isEmpty()) {
            throw new IllegalStateException("secretKeySupplier returned null or empty SecretValue");
        }

        URI uri = request.getURI();
        String rawPath = uri.getRawPath();
        if (rawPath == null || rawPath.isEmpty()) {
            rawPath = "/";
        }
        String rawQuery = uri.getRawQuery();
        String timestamp = Long.toString(this.clock.instant().getEpochSecond());
        String nonce = Ulid.next();
        String bodySha256 = CanonicalRequestSigner.INSTANCE.sha256Hex(body);

        String canonicalRequest = CanonicalRequestSigner.INSTANCE.canonicalRequest(
                request.getMethod().name(),
                rawPath,
                rawQuery,
                timestamp,
                nonce,
                bodySha256);
        String signature = CanonicalRequestSigner.INSTANCE.sign(secretKey, canonicalRequest);

        request.getHeaders().set(this.headers.appKeyHeader(), this.appKey);
        request.getHeaders().set(this.headers.timestampHeader(), timestamp);
        request.getHeaders().set(this.headers.nonceHeader(), nonce);
        request.getHeaders().set(this.headers.signatureHeader(), signature);

        if (this.internalActorSupplier != null
                && !request.getHeaders().containsHeader(SeedSignatureHeaders.INTERNAL_ACTOR_HEADER)) {
            var internalActor = this.internalActorSupplier.get();
            if (internalActor != null && !internalActor.isBlank()) {
                request.getHeaders().set(SeedSignatureHeaders.INTERNAL_ACTOR_HEADER, internalActor.strip());
            }
        }
        return execution.execute(request, body);
    }

    private static Supplier<SecretValue> validateStaticSecret(SecretValue secretKey) {
        if (secretKey == null || secretKey.isEmpty()) {
            throw new IllegalArgumentException("secretKey must not be empty");
        }
        return () -> secretKey;
    }
}
