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

import org.springframework.core.Ordered;

import cn.seedfire.kit.core.auth.SeedActor;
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
 *   <li>实现 {@link Ordered}，默认顺序 {@link #DEFAULT_FILTER_ORDER}（{@code HIGHEST_PRECEDENCE + 20}，晚于 {@code SeedAuthFilter} 的 {@code +15}）；
 *       无论直接注册为 {@code @Bean} 还是通过 {@code FilterRegistrationBean} 包装，执行顺序均确定一致；</li>
 *   <li>{@link #doFilterInternal} 由基类锁定为 {@code final} 以确保 {@code finally} 清理，验签与 Nonce 通过后自动绑定
 *       {@link SeedActor#service(String)}、写入请求属性 {@link #ATTR_CALLER_SERVICE_ID} 与 {@code X-Seed-Internal-Actor} MDC，
 *       子类如需附加自定义上下文请覆写 {@link #onInnerAuthenticated(HttpServletRequest, String)}。</li>
 * </ul>
 *
 * @since 0.5.3
 */
public abstract class AbstractInnerApiSignatureFilter extends AbstractOpenApiSignatureFilter<String> implements Ordered {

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

    /** 默认返回 {@link #DEFAULT_FILTER_ORDER}（{@code HIGHEST_PRECEDENCE + 20}），子类可按需覆写。 */
    @Override
    public int getOrder() {
        return DEFAULT_FILTER_ORDER;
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
        SeedAuthContext.bindActor(SeedActor.service(serviceId));
        SeedAuthContext.bindInternalActor(request.getHeader(SeedAuthHeaders.INTERNAL_ACTOR_HEADER));
        onInnerAuthenticated(request, serviceId);
    }

    /** 验签且绑定 {@code SERVICE} 主体与内网审计操作人后的扩展钩子（默认空实现，子类可按需覆写）。 */
    protected void onInnerAuthenticated(HttpServletRequest request, String serviceId) {
        // 默认无额外动作
    }
}
