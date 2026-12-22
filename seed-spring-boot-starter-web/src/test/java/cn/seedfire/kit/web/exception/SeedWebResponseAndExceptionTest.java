package cn.seedfire.kit.web.exception;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;

import jakarta.validation.ConstraintViolation;
import jakarta.validation.ConstraintViolationException;
import jakarta.validation.Valid;
import jakarta.validation.Validation;
import jakarta.validation.Validator;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.slf4j.MDC;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.jackson.autoconfigure.JacksonAutoConfiguration;
import org.springframework.boot.test.context.FilteredClassLoader;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.boot.webmvc.autoconfigure.WebMvcAutoConfiguration;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.multipart.MaxUploadSizeExceededException;
import org.springframework.web.server.ResponseStatusException;

import cn.seedfire.kit.core.api.ApiResponse;
import cn.seedfire.kit.core.api.CommonErrorCodes;
import cn.seedfire.kit.core.api.PageQuery;
import cn.seedfire.kit.core.api.PageResult;
import cn.seedfire.kit.core.api.SeedApiException;
import cn.seedfire.kit.core.crypto.CryptoException;
import cn.seedfire.kit.core.trace.TraceIds;
import cn.seedfire.kit.web.response.SeedResponseBodyAdvice;
import cn.seedfire.kit.web.response.SeedWebResponseAutoConfiguration;
import cn.seedfire.kit.web.trace.SeedWebTraceAutoConfiguration;
import cn.seedfire.kit.web.trace.TraceIdFilter;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.json.JsonMapper;

class SeedWebResponseAndExceptionTest {

    private static final ObjectMapper JSON = JsonMapper.builder().build();

    private final WebApplicationContextRunner fullContextRunner = new WebApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(
                    JacksonAutoConfiguration.class,
                    WebMvcAutoConfiguration.class,
                    SeedWebTraceAutoConfiguration.class,
                    SeedWebResponseAutoConfiguration.class,
                    SeedWebExceptionAutoConfiguration.class));

    @AfterEach
    void cleanupMdc() {
        MDC.clear();
    }

    @Test
    void jsonContractProducesExactFiveFieldsForApiResponseAndFourFieldsForPageResult() {
        ApiResponse<Void> empty = ApiResponse.ok();
        JsonNode responseNode = JSON.readTree(JSON.writeValueAsString(empty));
        assertThat(responseNode.propertyNames())
                .containsExactlyInAnyOrder("code", "message", "data", "traceId", "timestamp");
        assertThat(responseNode.has("ok")).isFalse();
        assertThat(responseNode.has("success")).isFalse();
        assertThat(responseNode.get("data").isNull()).isTrue();
        assertThat(responseNode.get("traceId").isNull()).isTrue();

        PageResult<String> page = PageResult.of(List.of("a", "b"), 45L, 2, 20);
        JsonNode pageNode = JSON.readTree(JSON.writeValueAsString(page));
        assertThat(pageNode.propertyNames())
                .containsExactlyInAnyOrder("records", "total", "page", "size");
        assertThat(pageNode.has("totalPages")).isFalse();
        assertThat(pageNode.has("hasNext")).isFalse();
    }

    @Test
    void startsCleanlyWithoutBeanValidationApiAndRespectsDisableToggles() {
        fullContextRunner
                .withClassLoader(new FilteredClassLoader("jakarta.validation"))
                .run(context -> {
                    assertThat(context).hasSingleBean(SeedResponseBodyAdvice.class);
                    assertThat(context).hasSingleBean(SeedApiExceptionHandler.class);
                    assertThat(context).hasSingleBean(SeedWebExceptionHandler.class);
                    assertThat(context).doesNotHaveBean(ConstraintViolationExtractor.class);
                });

        fullContextRunner
                .withPropertyValues(
                        "seed.web.response.enrich-enabled=false",
                        "seed.web.exception.enabled=false")
                .run(context -> {
                    assertThat(context).doesNotHaveBean(SeedResponseBodyAdvice.class);
                    assertThat(context).doesNotHaveBean(SeedApiExceptionHandler.class);
                    assertThat(context).doesNotHaveBean(SeedWebExceptionHandler.class);
                });
    }

    @Test
    void enrichesSuccessResponsesIncludingObjectDeclaredTypeAndLeavesTraceNullWhenUnset() {
        fullContextRunner
                .withUserConfiguration(DemoController.class)
                .run(context -> {
                    MockMvc mockMvc = MockMvcBuilders.webAppContextSetup(context)
                            .addFilters(context.getBean(TraceIdFilter.class))
                            .build();

                    // 1. 普通 ApiResponse.ok(data) 自动补齐 traceId 与 timestamp
                    MvcResult okRes = mockMvc.perform(get("/demo/ok")
                                    .header(TraceIds.HEADER_TRACE_ID, "trace-ok-001"))
                            .andExpect(status().isOk())
                            .andExpect(jsonPath("$.code").value("OK"))
                            .andExpect(jsonPath("$.message").value("OK"))
                            .andExpect(jsonPath("$.data").value("hello"))
                            .andExpect(jsonPath("$.traceId").value("trace-ok-001"))
                            .andExpect(jsonPath("$.timestamp").isNotEmpty())
                            .andReturn();
                    JsonNode okNode = JSON.readTree(okRes.getResponse().getContentAsString());
                    assertThat(okNode.propertyNames())
                            .containsExactlyInAnyOrder("code", "message", "data", "traceId", "timestamp");

                    // 2. 声明返回类型为 Object 或 ResponseEntity<ApiResponse<?>> 同样触发补齐
                    mockMvc.perform(get("/demo/as-object")
                                    .header(TraceIds.HEADER_TRACE_ID, "trace-obj-002"))
                            .andExpect(status().isOk())
                            .andExpect(jsonPath("$.traceId").value("trace-obj-002"))
                            .andExpect(jsonPath("$.timestamp").isNotEmpty());

                    mockMvc.perform(get("/demo/response-entity")
                                    .header(TraceIds.HEADER_TRACE_ID, "trace-entity-003"))
                            .andExpect(status().isCreated())
                            .andExpect(jsonPath("$.data").value("created"))
                            .andExpect(jsonPath("$.traceId").value("trace-entity-003"))
                            .andExpect(jsonPath("$.timestamp").isNotEmpty());

                    // 3. 手工传入空白 traceId 时从 MDC 回填；无上下文时归一为 null
                    mockMvc.perform(get("/demo/blank-trace")
                                    .header(TraceIds.HEADER_TRACE_ID, "trace-blank-004"))
                            .andExpect(status().isOk())
                            .andExpect(jsonPath("$.traceId").value("trace-blank-004"));

                    // 4. 非 ApiResponse 普通文本原样透传
                    mockMvc.perform(get("/demo/plain"))
                            .andExpect(status().isOk())
                            .andExpect(content().string("plain-text"));

                    // 5. PageQuery 直接通过 Spring MVC 参数绑定时 compact constructor 生效
                    mockMvc.perform(get("/demo/page?page=0&size=99999")
                                    .header(TraceIds.HEADER_TRACE_ID, "trace-page-005"))
                            .andExpect(status().isOk())
                            .andExpect(jsonPath("$.data.page").value(1))
                            .andExpect(jsonPath("$.data.size").value(PageQuery.MAX_SIZE));

                    // 6. 无 TraceIdFilter 且 MDC 为空时，traceId 保持 null（含空白串归一），不伪造孤立 ULID
                    MockMvc withoutFilter = MockMvcBuilders.webAppContextSetup(context).build();
                    withoutFilter.perform(get("/demo/ok"))
                            .andExpect(status().isOk())
                            .andExpect(jsonPath("$.traceId").doesNotExist());
                    withoutFilter.perform(get("/demo/blank-trace"))
                            .andExpect(status().isOk())
                            .andExpect(jsonPath("$.traceId").doesNotExist());
                });
    }

    @Test
    void mapsStandardExceptionsBusinessAdvicePrecedenceAndValidationDetails() {
        fullContextRunner
                .withUserConfiguration(DemoController.class, CustomBusinessAdvice.class)
                .run(context -> {
                    MockMvc mockMvc = MockMvcBuilders.webAppContextSetup(context)
                            .addFilters(context.getBean(TraceIdFilter.class))
                            .build();

                    // 1. SeedApiException 4xx 与 5xx
                    mockMvc.perform(get("/demo/api-404").header(TraceIds.HEADER_TRACE_ID, "trace-404"))
                            .andExpect(status().isNotFound())
                            .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_JSON))
                            .andExpect(jsonPath("$.code").value(CommonErrorCodes.NOT_FOUND))
                            .andExpect(jsonPath("$.message").value("Route not found"))
                            .andExpect(jsonPath("$.traceId").value("trace-404"));

                    mockMvc.perform(get("/demo/api-503").header(TraceIds.HEADER_TRACE_ID, "trace-503"))
                            .andExpect(status().isServiceUnavailable())
                            .andExpect(jsonPath("$.code").value("UPSTREAM_TIMEOUT"))
                            .andExpect(jsonPath("$.message").value("Upstream reload timeout"))
                            .andExpect(jsonPath("$.data").doesNotExist());

                    // 2. MethodArgumentNotValidException（@RequestBody @Valid）
                    mockMvc.perform(post("/demo/validate-body")
                                    .contentType(MediaType.APPLICATION_JSON)
                                    .content("{\"name\":\"\"}"))
                            .andExpect(status().isBadRequest())
                            .andExpect(jsonPath("$.code").value(CommonErrorCodes.VALIDATION_ERROR))
                            .andExpect(jsonPath("$.data.name").isNotEmpty());

                    // 3. HandlerMethodValidationException（方法参数约束）
                    mockMvc.perform(get("/demo/validate-param?count=0"))
                            .andExpect(status().isBadRequest())
                            .andExpect(jsonPath("$.code").value(CommonErrorCodes.VALIDATION_ERROR))
                            .andExpect(jsonPath("$.data").isMap());

                    // 4. ConstraintViolationException（经单一 Advice + ConstraintViolationExtractor 策略）
                    mockMvc.perform(get("/demo/constraint-violation"))
                            .andExpect(status().isBadRequest())
                            .andExpect(jsonPath("$.code").value(CommonErrorCodes.VALIDATION_ERROR))
                            .andExpect(jsonPath("$.data.name").isNotEmpty());

                    // 5. TypeMismatchException & HttpMessageNotReadableException
                    mockMvc.perform(get("/demo/type-mismatch?id=not-a-number"))
                            .andExpect(status().isBadRequest())
                            .andExpect(jsonPath("$.code").value(CommonErrorCodes.VALIDATION_ERROR));

                    mockMvc.perform(post("/demo/validate-body")
                                    .contentType(MediaType.APPLICATION_JSON)
                                    .content("{bad-json"))
                            .andExpect(status().isBadRequest())
                            .andExpect(jsonPath("$.code").value(CommonErrorCodes.VALIDATION_ERROR));

                    // 6. 405 / 415 / 406（带 Accept: text/plain 仍强制返回 application/json）/ 413
                    mockMvc.perform(post("/demo/ok"))
                            .andExpect(status().isMethodNotAllowed())
                            .andExpect(jsonPath("$.code").value(CommonErrorCodes.METHOD_NOT_ALLOWED));

                    mockMvc.perform(post("/demo/validate-body")
                                    .contentType(MediaType.TEXT_PLAIN)
                                    .content("hello"))
                            .andExpect(status().isUnsupportedMediaType())
                            .andExpect(jsonPath("$.code").value(CommonErrorCodes.UNSUPPORTED_MEDIA_TYPE));

                    mockMvc.perform(get("/demo/ok").accept(MediaType.TEXT_PLAIN))
                            .andExpect(status().isNotAcceptable())
                            .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_JSON))
                            .andExpect(jsonPath("$.code").value(CommonErrorCodes.NOT_ACCEPTABLE));

                    mockMvc.perform(get("/demo/too-large"))
                            .andExpect(status().isContentTooLarge())
                            .andExpect(jsonPath("$.code").value(CommonErrorCodes.PAYLOAD_TOO_LARGE));

                    // 7. ResponseStatusException（401/403/404/409/429、无 reason 回退 reasonPhrase、5xx 脱敏）
                    mockMvc.perform(get("/demo/status-401"))
                            .andExpect(status().isUnauthorized())
                            .andExpect(jsonPath("$.code").value(CommonErrorCodes.UNAUTHORIZED))
                            .andExpect(jsonPath("$.message").value(HttpStatus.UNAUTHORIZED.getReasonPhrase()));

                    mockMvc.perform(get("/demo/status-403"))
                            .andExpect(status().isForbidden())
                            .andExpect(jsonPath("$.code").value(CommonErrorCodes.FORBIDDEN))
                            .andExpect(jsonPath("$.message").value("Custom forbidden"));

                    mockMvc.perform(get("/demo/status-404"))
                            .andExpect(status().isNotFound())
                            .andExpect(jsonPath("$.code").value(CommonErrorCodes.NOT_FOUND))
                            .andExpect(jsonPath("$.message").value(HttpStatus.NOT_FOUND.getReasonPhrase()));

                    mockMvc.perform(get("/demo/status-409"))
                            .andExpect(status().isConflict())
                            .andExpect(jsonPath("$.code").value(CommonErrorCodes.CONFLICT))
                            .andExpect(jsonPath("$.message").value("Version conflict"));

                    mockMvc.perform(get("/demo/status-429"))
                            .andExpect(status().isTooManyRequests())
                            .andExpect(jsonPath("$.code").value(CommonErrorCodes.TOO_MANY_REQUESTS))
                            .andExpect(jsonPath("$.message").value("Rate limited"));

                    mockMvc.perform(get("/demo/status-502"))
                            .andExpect(status().isBadGateway())
                            .andExpect(jsonPath("$.code").value(CommonErrorCodes.INTERNAL_ERROR))
                            .andExpect(jsonPath("$.message").value(SeedWebExceptionProperties.DEFAULT_INTERNAL_ERROR_MESSAGE));

                    mockMvc.perform(get("/demo/status-503"))
                            .andExpect(status().isServiceUnavailable())
                            .andExpect(jsonPath("$.code").value(CommonErrorCodes.SERVICE_UNAVAILABLE))
                            .andExpect(jsonPath("$.message").value(SeedWebExceptionProperties.DEFAULT_INTERNAL_ERROR_MESSAGE));

                    // 8. CryptoException -> 500 CRYPTO_ERROR；IllegalArgumentException 默认不映 400（落 500）
                    mockMvc.perform(get("/demo/crypto-err"))
                            .andExpect(status().isInternalServerError())
                            .andExpect(jsonPath("$.code").value(CommonErrorCodes.CRYPTO_ERROR))
                            .andExpect(jsonPath("$.message").value(SeedWebExceptionProperties.DEFAULT_INTERNAL_ERROR_MESSAGE));

                    mockMvc.perform(get("/demo/iae"))
                            .andExpect(status().isInternalServerError())
                            .andExpect(jsonPath("$.code").value(CommonErrorCodes.INTERNAL_ERROR))
                            .andExpect(jsonPath("$.message").value(SeedWebExceptionProperties.DEFAULT_INTERNAL_ERROR_MESSAGE));

                    // 9. 业务高优先级 @Order(HIGHEST_PRECEDENCE + 10) Advice 优先拦截
                    mockMvc.perform(get("/demo/custom-biz"))
                            .andExpect(status().isConflict())
                            .andExpect(jsonPath("$.code").value("CUSTOM_BIZ_CONFLICT"));
                });
    }

    @Test
    void seedApiException503WrappingDataAccessCauseIsNotHijackedByHighPrecedenceBusinessAdvice() {
        fullContextRunner
                .withUserConfiguration(DemoController.class, SimulatedDataAccessBusinessAdvice.class)
                .run(context -> {
                    MockMvc mockMvc = MockMvcBuilders.webAppContextSetup(context)
                            .addFilters(context.getBean(TraceIdFilter.class))
                            .build();

                    // 1. 包装了底层 DataAccessException 的 503 SeedApiException 必须命中 SeedApiExceptionHandler 返回 503，绝不被业务 Advice 劫持成 500
                    mockMvc.perform(get("/demo/api-503-wrapping-data-access")
                                    .header(TraceIds.HEADER_TRACE_ID, "trace-503-wrap"))
                            .andExpect(status().isServiceUnavailable())
                            .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_JSON))
                            .andExpect(jsonPath("$.code").value(CommonErrorCodes.SERVICE_UNAVAILABLE))
                            .andExpect(jsonPath("$.message").value("Redis auth store unavailable"))
                            .andExpect(jsonPath("$.data").doesNotExist())
                            .andExpect(jsonPath("$.traceId").value("trace-503-wrap"));

                    // 2. 带 detail 与底层 DataAccessException cause 的自定义 503 同样返回 503 且 5xx 不泄漏 detail
                    mockMvc.perform(get("/demo/api-503-custom-with-detail-and-cause")
                                    .header(TraceIds.HEADER_TRACE_ID, "trace-503-detail"))
                            .andExpect(status().isServiceUnavailable())
                            .andExpect(jsonPath("$.code").value("AUTH_STORE_UNAVAILABLE"))
                            .andExpect(jsonPath("$.message").value("Auth store unavailable"))
                            .andExpect(jsonPath("$.data").doesNotExist())
                            .andExpect(jsonPath("$.traceId").value("trace-503-detail"));

                    // 3. 普通未包装的底层 DataAccessException 仍正常落入业务 @Order(HIGHEST_PRECEDENCE + 10) Advice
                    mockMvc.perform(get("/demo/raw-data-access")
                                    .header(TraceIds.HEADER_TRACE_ID, "trace-raw-da"))
                            .andExpect(status().isInternalServerError())
                            .andExpect(jsonPath("$.code").value("BIZ_DATA_ACCESS_ERROR"))
                            .andExpect(jsonPath("$.traceId").value("trace-raw-da"));
                });
    }

    @Test
    void omitsValidationDetailsAndOverridesDefault500MessageWhenConfigured() {
        fullContextRunner
                .withPropertyValues(
                        "seed.web.exception.include-validation-details=false",
                        "seed.web.exception.default-internal-error-message=系统内部异常，请稍后重试")
                .withUserConfiguration(DemoController.class)
                .run(context -> {
                    MockMvc mockMvc = MockMvcBuilders.webAppContextSetup(context).build();

                    mockMvc.perform(post("/demo/validate-body")
                                    .contentType(MediaType.APPLICATION_JSON)
                                    .content("{\"name\":\"\"}"))
                            .andExpect(status().isBadRequest())
                            .andExpect(jsonPath("$.code").value(CommonErrorCodes.VALIDATION_ERROR))
                            .andExpect(jsonPath("$.data").doesNotExist());

                    mockMvc.perform(get("/demo/validate-param?count=0"))
                            .andExpect(status().isBadRequest())
                            .andExpect(jsonPath("$.code").value(CommonErrorCodes.VALIDATION_ERROR))
                            .andExpect(jsonPath("$.data").doesNotExist());

                    mockMvc.perform(get("/demo/constraint-violation"))
                            .andExpect(status().isBadRequest())
                            .andExpect(jsonPath("$.code").value(CommonErrorCodes.VALIDATION_ERROR))
                            .andExpect(jsonPath("$.data").doesNotExist());

                    mockMvc.perform(get("/demo/iae"))
                            .andExpect(status().isInternalServerError())
                            .andExpect(jsonPath("$.message").value("系统内部异常，请稍后重试"));
                });
    }

    static class CustomBizException extends RuntimeException {
        CustomBizException(String message) {
            super(message);
        }
    }

    static class SimulatedDataAccessException extends RuntimeException {
        SimulatedDataAccessException(String message) {
            super(message);
        }
    }

    static class SimulatedDataRetrievalFailureException extends SimulatedDataAccessException {
        SimulatedDataRetrievalFailureException(String message) {
            super(message);
        }
    }

    @RestControllerAdvice
    @Order(Ordered.HIGHEST_PRECEDENCE + 10)
    static class SimulatedDataAccessBusinessAdvice {

        @ExceptionHandler(SimulatedDataAccessException.class)
        ResponseEntity<ApiResponse<Void>> handleDataAccess(SimulatedDataAccessException ex) {
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR)
                    .contentType(MediaType.APPLICATION_JSON)
                    .body(ApiResponse.error("BIZ_DATA_ACCESS_ERROR", ex.getMessage(), MDC.get(TraceIds.MDC_TRACE_ID)));
        }
    }

    @RestControllerAdvice
    @Order(Ordered.HIGHEST_PRECEDENCE + 10)
    static class CustomBusinessAdvice {

        @ExceptionHandler(CustomBizException.class)
        ResponseEntity<ApiResponse<Void>> handleCustom(CustomBizException ex) {
            return ResponseEntity.status(HttpStatus.CONFLICT)
                    .contentType(MediaType.APPLICATION_JSON)
                    .body(ApiResponse.error("CUSTOM_BIZ_CONFLICT", ex.getMessage(), MDC.get(TraceIds.MDC_TRACE_ID)));
        }
    }

    record CreatePayload(@NotBlank(message = "name must not be blank") String name) {
    }

    @RestController
    static class DemoController {

        private static final Validator VALIDATOR = Validation.buildDefaultValidatorFactory().getValidator();

        @GetMapping(value = "/demo/ok", produces = MediaType.APPLICATION_JSON_VALUE)
        ApiResponse<String> ok() {
            return ApiResponse.ok("hello");
        }

        @GetMapping("/demo/as-object")
        Object asObject() {
            return new ApiResponse<>(CommonErrorCodes.OK, "OK", "boxed", null, null);
        }

        @GetMapping("/demo/response-entity")
        ResponseEntity<ApiResponse<String>> responseEntity() {
            return ResponseEntity.status(HttpStatus.CREATED).body(ApiResponse.ok("created"));
        }

        @GetMapping("/demo/blank-trace")
        ApiResponse<String> blankTrace() {
            return new ApiResponse<>(CommonErrorCodes.OK, "OK", "blank", "   ", Instant.now());
        }

        @GetMapping("/demo/plain")
        String plain() {
            return "plain-text";
        }

        @GetMapping("/demo/page")
        ApiResponse<PageResult<String>> page(PageQuery query) {
            return ApiResponse.ok(PageResult.empty(query));
        }

        @GetMapping("/demo/api-404")
        ApiResponse<Void> api404() {
            throw SeedApiException.notFound("Route not found");
        }

        @GetMapping("/demo/api-503")
        ApiResponse<Void> api503() {
            throw new SeedApiException(503, "UPSTREAM_TIMEOUT", "Upstream reload timeout",
                    Map.of("internalHost", "10.0.0.12"));
        }

        @PostMapping("/demo/validate-body")
        ApiResponse<String> validateBody(@Valid @RequestBody CreatePayload payload) {
            return ApiResponse.ok(payload.name());
        }

        @GetMapping("/demo/validate-param")
        ApiResponse<Integer> validateParam(@RequestParam @Min(1) int count) {
            return ApiResponse.ok(count);
        }

        @GetMapping("/demo/constraint-violation")
        ApiResponse<Void> constraintViolation() {
            Set<ConstraintViolation<CreatePayload>> violations = VALIDATOR.validate(new CreatePayload(""));
            throw new ConstraintViolationException(violations);
        }

        @GetMapping("/demo/type-mismatch")
        ApiResponse<Integer> typeMismatch(@RequestParam int id) {
            return ApiResponse.ok(id);
        }

        @GetMapping("/demo/too-large")
        ApiResponse<Void> tooLarge() {
            throw new MaxUploadSizeExceededException(1024L);
        }

        @GetMapping("/demo/status-401")
        ApiResponse<Void> status401() {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED);
        }

        @GetMapping("/demo/status-403")
        ApiResponse<Void> status403() {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Custom forbidden");
        }

        @GetMapping("/demo/status-404")
        ApiResponse<Void> status404() {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND);
        }

        @GetMapping("/demo/status-409")
        ApiResponse<Void> status409() {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Version conflict");
        }

        @GetMapping("/demo/status-429")
        ApiResponse<Void> status429() {
            throw new ResponseStatusException(HttpStatus.TOO_MANY_REQUESTS, "Rate limited");
        }

        @GetMapping("/demo/status-502")
        ApiResponse<Void> status502() {
            throw new ResponseStatusException(HttpStatus.BAD_GATEWAY, "Secret upstream host 10.0.0.1");
        }

        @GetMapping("/demo/status-503")
        ApiResponse<Void> status503() {
            throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, "Secret redis host 10.0.0.2");
        }

        @GetMapping("/demo/api-503-wrapping-data-access")
        ApiResponse<Void> api503WrappingDataAccess() {
            throw SeedApiException.serviceUnavailable(
                    "Redis auth store unavailable",
                    new SimulatedDataRetrievalFailureException("redis down"));
        }

        @GetMapping("/demo/api-503-custom-with-detail-and-cause")
        ApiResponse<Void> api503CustomWithDetailAndCause() {
            throw new SeedApiException(
                    503,
                    "AUTH_STORE_UNAVAILABLE",
                    "Auth store unavailable",
                    Map.of("internalHost", "10.0.0.9"),
                    new SimulatedDataRetrievalFailureException("redis down"));
        }

        @GetMapping("/demo/raw-data-access")
        ApiResponse<Void> rawDataAccess() {
            throw new SimulatedDataRetrievalFailureException("pg constraint violation");
        }

        @GetMapping("/demo/crypto-err")
        ApiResponse<Void> cryptoErr() {
            throw new CryptoException(CryptoException.Reason.DECRYPTION_FAILED, "bad key ring");
        }

        @GetMapping("/demo/iae")
        ApiResponse<Void> iae() {
            throw new IllegalArgumentException("internal invariant broken");
        }

        @GetMapping("/demo/custom-biz")
        ApiResponse<Void> customBiz() {
            throw new CustomBizException("duplicate domain state");
        }
    }
}
