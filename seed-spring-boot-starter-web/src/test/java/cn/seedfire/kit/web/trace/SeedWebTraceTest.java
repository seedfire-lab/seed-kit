package cn.seedfire.kit.web.trace;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.slf4j.MDC;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.restclient.RestClientCustomizer;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.http.HttpStatus;
import org.springframework.http.client.ClientHttpResponse;
import org.springframework.mock.http.client.MockClientHttpRequest;
import org.springframework.mock.http.client.MockClientHttpResponse;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.client.RestClient;

import cn.seedfire.kit.core.trace.TraceIds;

class SeedWebTraceTest {

    private final WebApplicationContextRunner contextRunner = new WebApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(SeedWebTraceAutoConfiguration.class));

    @AfterEach
    void cleanupMdc() {
        MDC.clear();
    }

    @Test
    void registersFilterInterceptorAndRestClientCustomizerByDefault() {
        contextRunner.run(context -> {
            assertThat(context).hasSingleBean(TraceIdFilter.class);
            assertThat(context).hasSingleBean(TraceIdClientHttpRequestInterceptor.class);
            assertThat(context).hasSingleBean(RestClientCustomizer.class);
        });
    }

    @Test
    void disablesAutoConfigurationWhenPropertyIsFalse() {
        contextRunner
                .withPropertyValues("seed.web.trace.enabled=false")
                .run(context -> {
                    assertThat(context).doesNotHaveBean(TraceIdFilter.class);
                    assertThat(context).doesNotHaveBean(TraceIdClientHttpRequestInterceptor.class);
                    assertThat(context).doesNotHaveBean(RestClientCustomizer.class);
                });
    }

    @Test
    void traceIdFilterPropagatesValidHeaderRebuildsInvalidAndPreservesUnrelatedMdc() throws Exception {
        TraceIdFilter filter = new TraceIdFilter(TraceIds.HEADER_TRACE_ID, true, 0);
        MockMvc mockMvc = MockMvcBuilders.standaloneSetup(new EchoTraceController())
                .addFilters(filter)
                .build();

        // 1. 合法入站 Header 原样透传并回写响应头，且不误清无关 MDC 键
        MDC.put("unrelatedKey", "keep-me");
        MvcResult validResult = mockMvc.perform(get("/echo").header(TraceIds.HEADER_TRACE_ID, "trace-valid-001"))
                .andExpect(status().isOk())
                .andExpect(header().string(TraceIds.HEADER_TRACE_ID, "trace-valid-001"))
                .andReturn();
        assertThat(validResult.getResponse().getContentAsString()).isEqualTo("trace-valid-001");
        assertThat(MDC.get(TraceIds.MDC_TRACE_ID)).isNull();
        assertThat(MDC.get("unrelatedKey")).isEqualTo("keep-me");

        // 2. 含换行注入的非法 Header 被丢弃并签发新 ULID
        MvcResult invalidResult = mockMvc.perform(get("/echo").header(TraceIds.HEADER_TRACE_ID, "bad\r\ninject"))
                .andExpect(status().isOk())
                .andReturn();
        String regenerated = invalidResult.getResponse().getHeader(TraceIds.HEADER_TRACE_ID);
        assertThat(regenerated).isNotBlank().isNotEqualTo("bad\r\ninject");
        assertThat(TraceIds.isValid(regenerated)).isTrue();
        assertThat(invalidResult.getResponse().getContentAsString()).isEqualTo(regenerated);
    }

    @Test
    void restClientInterceptorPropagatesMdcTraceIdWithoutOverwritingExplicitHeader() {
        AtomicReference<String> capturedHeader = new AtomicReference<>();
        RestClient.Builder builder = RestClient.builder()
                .requestFactory((uri, method) -> new MockClientHttpRequest(method, uri) {
                    @Override
                    protected ClientHttpResponse executeInternal() {
                        capturedHeader.set(getHeaders().getFirst(TraceIds.HEADER_TRACE_ID));
                        return new MockClientHttpResponse("ok".getBytes(StandardCharsets.UTF_8), HttpStatus.OK);
                    }
                });

        TraceIdClientHttpRequestInterceptor interceptor = new TraceIdClientHttpRequestInterceptor();
        new SeedWebTraceAutoConfiguration.RestClientTraceConfiguration()
                .seedTraceIdRestClientCustomizer(interceptor)
                .customize(builder);
        RestClient client = builder.build();

        // 自动透传当前 MDC traceId
        MDC.put(TraceIds.MDC_TRACE_ID, "trace-outbound-123");
        client.get().uri("http://seed-internal/api").retrieve().body(String.class);
        assertThat(capturedHeader.get()).isEqualTo("trace-outbound-123");

        // 调用方显式指定 Header 时不被覆盖
        client.get().uri("http://seed-internal/api")
                .header(TraceIds.HEADER_TRACE_ID, "explicit-trace-999")
                .retrieve()
                .body(String.class);
        assertThat(capturedHeader.get()).isEqualTo("explicit-trace-999");
    }

    @RestController
    static class EchoTraceController {

        @GetMapping("/echo")
        String echo() {
            return MDC.get(TraceIds.MDC_TRACE_ID);
        }
    }
}
