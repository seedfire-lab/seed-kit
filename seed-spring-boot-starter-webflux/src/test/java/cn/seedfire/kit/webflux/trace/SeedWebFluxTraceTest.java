package cn.seedfire.kit.webflux.trace;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.concurrent.atomic.AtomicReference;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.slf4j.MDC;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ReactiveWebApplicationContextRunner;
import org.springframework.boot.webclient.WebClientCustomizer;
import org.springframework.http.HttpStatus;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;
import org.springframework.web.reactive.function.client.ClientResponse;
import org.springframework.web.reactive.function.client.WebClient;
import org.springframework.web.server.WebFilterChain;

import cn.seedfire.kit.core.trace.TraceIds;
import io.micrometer.context.ContextRegistry;
import reactor.core.publisher.Hooks;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;
import reactor.util.context.Context;

class SeedWebFluxTraceTest {

    private final ReactiveWebApplicationContextRunner contextRunner = new ReactiveWebApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(SeedWebFluxTraceAutoConfiguration.class));

    @AfterEach
    void cleanupMdc() {
        MDC.clear();
    }

    @Test
    void registersFilterExchangeFilterWebClientCustomizerAndMicrometerAccessorsByDefault() {
        contextRunner.run(context -> {
            assertThat(context).hasSingleBean(TraceIdWebFilter.class);
            assertThat(context).hasSingleBean(TraceIdExchangeFilterFunction.class);
            assertThat(context).hasSingleBean(WebClientCustomizer.class);
            assertThat(ContextRegistry.getInstance().getThreadLocalAccessors())
                    .extracting(accessor -> accessor.key())
                    .contains(TraceIds.MDC_TRACE_ID, TraceIds.MDC_SPAN_ID);
        });
    }

    @Test
    void disablesAutoConfigurationWhenPropertyIsFalse() {
        contextRunner
                .withPropertyValues("seed.webflux.trace.enabled=false")
                .run(context -> {
                    assertThat(context).doesNotHaveBean(TraceIdWebFilter.class);
                    assertThat(context).doesNotHaveBean(TraceIdExchangeFilterFunction.class);
                    assertThat(context).doesNotHaveBean(WebClientCustomizer.class);
                });
    }

    @Test
    void disablesOnlyEntryFilterWhenFilterEnabledIsFalseForEdgeGateways() {
        contextRunner
                .withPropertyValues("seed.webflux.trace.filter-enabled=false")
                .run(context -> {
                    assertThat(context).doesNotHaveBean(TraceIdWebFilter.class);
                    assertThat(context).hasSingleBean(TraceIdExchangeFilterFunction.class);
                    assertThat(context).hasSingleBean(WebClientCustomizer.class);
                });
    }

    @Test
    void traceIdWebFilterPropagatesAcrossThreadHopAndRebuildsInvalidHeader() {
        ContextRegistry.getInstance().registerThreadLocalAccessor(new MdcTraceThreadLocalAccessor(TraceIds.MDC_TRACE_ID));
        Hooks.enableAutomaticContextPropagation();

        TraceIdWebFilter filter = new TraceIdWebFilter(TraceIds.HEADER_TRACE_ID, true, 0);

        // 1. 合法 Header 透传 + 跨 boundedElastic 线程切换后 MDC 依然不丢
        MockServerWebExchange validExchange = MockServerWebExchange.from(
                MockServerHttpRequest.get("/proxy/orders")
                        .header(TraceIds.HEADER_TRACE_ID, "trace-reactive-001")
                        .build());

        AtomicReference<String> mdcAfterThreadHop = new AtomicReference<>();
        AtomicReference<String> ctxValue = new AtomicReference<>();
        WebFilterChain hopChain = exchange -> Mono.just("work")
                .publishOn(Schedulers.boundedElastic())
                .flatMap(v -> Mono.deferContextual(ctx -> {
                    ctxValue.set(ctx.getOrDefault(TraceIds.MDC_TRACE_ID, null));
                    mdcAfterThreadHop.set(MDC.get(TraceIds.MDC_TRACE_ID));
                    return Mono.empty();
                }));

        filter.filter(validExchange, hopChain).block();

        assertThat(validExchange.getResponse().getHeaders().getFirst(TraceIds.HEADER_TRACE_ID))
                .isEqualTo("trace-reactive-001");
        assertThat(validExchange.<String>getAttribute(TraceIds.MDC_TRACE_ID))
                .isEqualTo("trace-reactive-001");
        assertThat(ctxValue.get()).isEqualTo("trace-reactive-001");
        assertThat(mdcAfterThreadHop.get()).isEqualTo("trace-reactive-001");

        // 2. 含注入字符的非法 Header 自动重建为合法 ULID
        MockServerWebExchange invalidExchange = MockServerWebExchange.from(
                MockServerHttpRequest.get("/proxy/orders")
                        .header(TraceIds.HEADER_TRACE_ID, "bad value with space")
                        .build());
        filter.filter(invalidExchange, exchange -> Mono.empty()).block();

        String regenerated = invalidExchange.getResponse().getHeaders().getFirst(TraceIds.HEADER_TRACE_ID);
        assertThat(regenerated).isNotBlank().isNotEqualTo("bad value with space");
        assertThat(TraceIds.isValid(regenerated)).isTrue();
    }

    @Test
    void webClientCustomizerPropagatesReactorContextAndFallsBackToMdcWithoutOverwritingExplicitHeader() {
        AtomicReference<String> capturedHeader = new AtomicReference<>();
        WebClient.Builder builder = WebClient.builder()
                .exchangeFunction(request -> {
                    capturedHeader.set(request.headers().getFirst(TraceIds.HEADER_TRACE_ID));
                    return Mono.just(ClientResponse.create(HttpStatus.OK).body("ok").build());
                });

        new SeedWebFluxTraceAutoConfiguration.WebClientTraceConfiguration()
                .seedTraceIdWebClientCustomizer(new TraceIdExchangeFilterFunction())
                .customize(builder);
        WebClient webClient = builder.build();

        // 1. 从 Reactor Context 自动透传 X-Trace-Id
        webClient.get().uri("http://seed-downstream/api")
                .retrieve()
                .bodyToMono(String.class)
                .contextWrite(Context.of(TraceIds.MDC_TRACE_ID, "trace-webclient-777"))
                .block();
        assertThat(capturedHeader.get()).isEqualTo("trace-webclient-777");

        // 2. Context 值非法时回退读取 MDC
        MDC.put(TraceIds.MDC_TRACE_ID, "trace-mdc-fallback");
        webClient.get().uri("http://seed-downstream/api")
                .retrieve()
                .bodyToMono(String.class)
                .contextWrite(Context.of(TraceIds.MDC_TRACE_ID, "bad\ninvalid"))
                .block();
        assertThat(capturedHeader.get()).isEqualTo("trace-mdc-fallback");

        // 3. 调用方显式指定 Header 时不被覆盖
        webClient.get().uri("http://seed-downstream/api")
                .header(TraceIds.HEADER_TRACE_ID, "explicit-reactive-888")
                .retrieve()
                .bodyToMono(String.class)
                .contextWrite(Context.of(TraceIds.MDC_TRACE_ID, "trace-webclient-777"))
                .block();
        assertThat(capturedHeader.get()).isEqualTo("explicit-reactive-888");
    }
}
