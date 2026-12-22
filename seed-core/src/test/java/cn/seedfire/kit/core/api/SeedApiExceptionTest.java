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
        SeedApiException customUnauth = SeedApiException.unauthorized("TOKEN_EXPIRED", "expired");
        assertThat(customUnauth.httpStatus()).isEqualTo(401);
        assertThat(customUnauth.errorCode()).isEqualTo("TOKEN_EXPIRED");
        assertThat(SeedApiException.forbidden("READ_ONLY", "read only").errorCode()).isEqualTo("READ_ONLY");
        assertThat(SeedApiException.notFound("missing").httpStatus()).isEqualTo(404);
        assertThat(SeedApiException.duplicateKey("exists").errorCode()).isEqualTo(CommonErrorCodes.DUPLICATE_KEY);
        SeedApiException tooLarge = SeedApiException.payloadTooLarge("body exceeds 10MB");
        assertThat(tooLarge.httpStatus()).isEqualTo(413);
        assertThat(tooLarge.errorCode()).isEqualTo(CommonErrorCodes.PAYLOAD_TOO_LARGE);
        assertThat(SeedApiException.tooManyRequests("slow down").httpStatus()).isEqualTo(429);

        IllegalStateException cause = new IllegalStateException("boom");
        SeedApiException internal = SeedApiException.internalError("Service unavailable", cause);
        assertThat(internal.httpStatus()).isEqualTo(500);
        assertThat(internal.isServerError()).isTrue();
        assertThat(internal.getCause()).isSameAs(cause);

        SeedApiException unavailable = SeedApiException.serviceUnavailable("Redis unavailable");
        assertThat(unavailable.httpStatus()).isEqualTo(503);
        assertThat(unavailable.errorCode()).isEqualTo(CommonErrorCodes.SERVICE_UNAVAILABLE);
        assertThat(unavailable.isServerError()).isTrue();
        assertThat(unavailable.getCause()).isNull();

        SeedApiException unavailableWithCause = SeedApiException.serviceUnavailable("Redis down", cause);
        assertThat(unavailableWithCause.httpStatus()).isEqualTo(503);
        assertThat(unavailableWithCause.errorCode()).isEqualTo(CommonErrorCodes.SERVICE_UNAVAILABLE);
        assertThat(unavailableWithCause.getCause()).isSameAs(cause);

        SeedApiException customUnavailable =
                SeedApiException.serviceUnavailable("AUTH_STORE_UNAVAILABLE", "Auth store down", cause);
        assertThat(customUnavailable.httpStatus()).isEqualTo(503);
        assertThat(customUnavailable.errorCode()).isEqualTo("AUTH_STORE_UNAVAILABLE");
        assertThat(customUnavailable.getCause()).isSameAs(cause);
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

        // Blank custom errorCode on factories must fall back to matching standard code, never wrong code
        assertThat(SeedApiException.unauthorized("   ", "bad").errorCode())
                .isEqualTo(CommonErrorCodes.UNAUTHORIZED);
        assertThat(SeedApiException.unauthorized(null, "bad").errorCode())
                .isEqualTo(CommonErrorCodes.UNAUTHORIZED);
        assertThat(SeedApiException.forbidden("  ", "denied").errorCode())
                .isEqualTo(CommonErrorCodes.FORBIDDEN);
        assertThat(SeedApiException.conflict("", "conflict", null).errorCode())
                .isEqualTo(CommonErrorCodes.CONFLICT);
        assertThat(SeedApiException.tooManyRequests(null, "limited", null).errorCode())
                .isEqualTo(CommonErrorCodes.TOO_MANY_REQUESTS);
        assertThat(SeedApiException.serviceUnavailable("   ", "store down", null).errorCode())
                .isEqualTo(CommonErrorCodes.SERVICE_UNAVAILABLE);
        assertThat(SeedApiException.serviceUnavailable(null, "store down", null).errorCode())
                .isEqualTo(CommonErrorCodes.SERVICE_UNAVAILABLE);
    }
}
