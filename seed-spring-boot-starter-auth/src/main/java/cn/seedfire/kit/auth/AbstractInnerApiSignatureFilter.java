package cn.seedfire.kit.auth;

import java.io.IOException;
import java.time.Clock;
import java.time.Duration;
import java.util.Collection;
import java.util.List;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import cn.seedfire.kit.core.crypto.SeedSignatureHeaders;
import cn.seedfire.kit.core.crypto.SignatureValidator;
import cn.seedfire.kit.web.signature.AbstractOpenApiSignatureFilter;
import cn.seedfire.kit.web.signature.CachedBodyHttpServletRequest;
import tools.jackson.databind.json.JsonMapper;

/**
 * 内网 {@code /inner/**} 服务间 AK/SK 签名校验极薄基类（不强绑 Redis，业务仅需实现凭证查找与 Nonce 去重）。
 *
 * <p>内置契约：
 * <ul>
 *   <li>协议头固定采用 {@link SeedSignatureHeaders#INNER_DEFAULTS}（{@code X-Seed-Service-Id} 等）；</li>
 *   <li>默认二次兜底前缀 {@code /inner}，仍建议通过 {@code FilterRegistrationBean} 显式限定 {@code /inner/*} 并设序 {@link #DEFAULT_FILTER_ORDER}（晚于 {@code SeedAuthFilter} 的 {@code +15}）；</li>
 *   <li>验签与 Nonce 通过后自动记录调用方服务标识属性 {@link #ATTR_CALLER_SERVICE_ID}、绑定 {@code X-Seed-Internal-Actor} 至 MDC，并在 {@code finally} 块强制清理上下文与 MDC。</li>
 * </ul>
 *
 * @since 0.5.3
 */
public abstract class AbstractInnerApiSignatureFilter extends AbstractOpenApiSignatureFilter<String> {

    /** 认证通过后写入 {@link HttpServletRequest} 属性的调用方服务编码键名。 */
    public static final String ATTR_CALLER_SERVICE_ID = "seed.inner.callerServiceId";

    /** 默认内网签名过滤器拦截前缀。 */
    public static final List<String> DEFAULT_INNER_PREFIXES = List.of("/inner");

    /** 使用默认内网协议头、±300s 时钟偏移、10 MB 请求体上限与 {@code /inner} 前缀构造基类。 */
    protected AbstractInnerApiSignatureFilter() {
        this(SignatureValidator.DEFAULT_MAX_CLOCK_SKEW,
                CachedBodyHttpServletRequest.DEFAULT_MAX_BODY_BYTES,
                DEFAULT_INNER_PREFIXES,
                null,
                null);
    }

    /** 使用自定义时钟偏移、请求体上限、拦截前缀与可选 {@link JsonMapper} / {@link Clock} 构造基类。 */
    protected AbstractInnerApiSignatureFilter(Duration maxClockSkew,
                                              int maxBodyBytes,
                                              Collection<String> pathPrefixes,
                                              JsonMapper jsonMapper,
                                              Clock clock) {
        super(SeedSignatureHeaders.INNER_DEFAULTS,
                maxClockSkew,
                maxBodyBytes,
                (pathPrefixes == null || pathPrefixes.isEmpty()) ? DEFAULT_INNER_PREFIXES : pathPrefixes,
                jsonMapper,
                clock);
    }

    @Override
    protected final void doFilterInternal(HttpServletRequest request,
                                          HttpServletResponse response,
                                          FilterChain filterChain) throws ServletException, IOException {
        try {
            super.doFilterInternal(request, response, filterChain);
        } finally {
            SeedAuthContext.clear();
        }
    }

    @Override
    protected final void onAuthenticated(HttpServletRequest request, String serviceId) {
        request.setAttribute(ATTR_CALLER_SERVICE_ID, serviceId);
        SeedAuthContext.bindInternalActor(request.getHeader(SeedAuthHeaders.INTERNAL_ACTOR_HEADER));
        onInnerAuthenticated(request, serviceId);
    }

    /** 验签且绑定内网审计操作人后的扩展钩子（默认空实现，子类可按需附加服务级上下文）。 */
    protected void onInnerAuthenticated(HttpServletRequest request, String serviceId) {
        // 默认无额外动作
    }
}
