package cn.seedfire.kit.core.api;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.Map;

import org.junit.jupiter.api.Test;

class SeedApiExceptionTest {

    @Test
    void factoriesProduceExpectedHttpStatusAndErrorCodes() {
        SeedApiException val = SeedApiException.validation("bad field", Map.of("email", "invalid"));
        assertThat(val.httpStatus()).isEqualTo(400);
        assertThat(val.errorCode()).isEqualTo(CommonErrorCodes.VALIDATION_ERROR);
        assertThat(val.detail()).isEqualTo(Map.of("email", "invalid"));
        assertThat(val.isServerError()).isFalse();

        assertThat(SeedApiException.unauthorized("no token").httpStatus()).isEqualTo(401);
        assertThat(SeedApiException.forbidden("READ_ONLY", "read only").errorCode()).isEqualTo("READ_ONLY");
        assertThat(SeedApiException.notFound("missing").httpStatus()).isEqualTo(404);
        assertThat(SeedApiException.duplicateKey("exists").errorCode()).isEqualTo(CommonErrorCodes.DUPLICATE_KEY);
        assertThat(SeedApiException.tooManyRequests("slow down").httpStatus()).isEqualTo(429);

        IllegalStateException cause = new IllegalStateException("boom");
        SeedApiException internal = SeedApiException.internalError("Service unavailable", cause);
        assertThat(internal.httpStatus()).isEqualTo(500);
        assertThat(internal.isServerError()).isTrue();
        assertThat(internal.getCause()).isSameAs(cause);
    }

    @Test
    void validatesHttpStatusRangeAndFallsBackBlankErrorCode() {
        SeedApiException blankCode = new SeedApiException(502, "   ", "Upstream error");
        assertThat(blankCode.errorCode()).isEqualTo(CommonErrorCodes.INTERNAL_ERROR);
        assertThat(blankCode.isServerError()).isTrue();

        assertThatThrownBy(() -> new SeedApiException(200, "OK", "not error"))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new SeedApiException(600, "ERR", "out of range"))
                .isInstanceOf(IllegalArgumentException.class);
    }
}
