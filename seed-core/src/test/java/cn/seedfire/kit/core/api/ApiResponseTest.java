package cn.seedfire.kit.core.api;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Instant;
import java.util.Map;

import org.junit.jupiter.api.Test;

class ApiResponseTest {

    @Test
    void buildsOkResponsesWithDefaultAndCustomMessages() {
        ApiResponse<Void> emptyOk = ApiResponse.ok();
        assertThat(emptyOk.success()).isTrue();
        assertThat(emptyOk.code()).isEqualTo(CommonErrorCodes.OK);
        assertThat(emptyOk.message()).isEqualTo("OK");
        assertThat(emptyOk.data()).isNull();
        assertThat(emptyOk.traceId()).isNull();
        assertThat(emptyOk.timestamp()).isNotNull();

        ApiResponse<String> dataOk = ApiResponse.ok("payload");
        assertThat(dataOk.success()).isTrue();
        assertThat(dataOk.data()).isEqualTo("payload");
        assertThat(dataOk.traceId()).isNull();

        ApiResponse<String> tracedOk = ApiResponse.ok("操作成功", "payload", "trace-001");
        assertThat(tracedOk.success()).isTrue();
        assertThat(tracedOk.message()).isEqualTo("操作成功");
        assertThat(tracedOk.traceId()).isEqualTo("trace-001");

        ApiResponse<Void> msgOnlyOk = ApiResponse.okWithMessage("路由已删除");
        assertThat(msgOnlyOk.success()).isTrue();
        assertThat(msgOnlyOk.message()).isEqualTo("路由已删除");
        assertThat(msgOnlyOk.data()).isNull();
        assertThat(msgOnlyOk.traceId()).isNull();

        ApiResponse<String> msgDataOk = ApiResponse.okWithMessage("路由创建成功", "route-01");
        assertThat(msgDataOk.success()).isTrue();
        assertThat(msgDataOk.message()).isEqualTo("路由创建成功");
        assertThat(msgDataOk.data()).isEqualTo("route-01");
        assertThat(msgDataOk.traceId()).isNull();
    }

    @Test
    void buildsErrorResponsesAndImmutableCopies() {
        Map<String, String> details = Map.of("name", "must not be blank");
        ApiResponse<Map<String, String>> err = ApiResponse.error(
                CommonErrorCodes.VALIDATION_ERROR, "Invalid input", details, "trace-err");

        assertThat(err.success()).isFalse();
        assertThat(err.code()).isEqualTo(CommonErrorCodes.VALIDATION_ERROR);
        assertThat(err.data()).containsEntry("name", "must not be blank");
        assertThat(err.traceId()).isEqualTo("trace-err");

        ApiResponse<Void> simpleErr = ApiResponse.error(CommonErrorCodes.NOT_FOUND, "Missing", null);
        assertThat(simpleErr.success()).isFalse();
        assertThat(simpleErr.data()).isNull();

        Instant fixed = Instant.parse("2026-12-20T00:00:00Z");
        ApiResponse<Void> enriched = simpleErr.withTraceIdAndTimestamp("trace-new", fixed);
        assertThat(enriched.traceId()).isEqualTo("trace-new");
        assertThat(enriched.timestamp()).isEqualTo(fixed);
        assertThat(simpleErr.traceId()).isNull();
    }
}
