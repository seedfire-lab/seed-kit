package cn.seedfire.kit.web.exception;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Servlet 全局异常处理配置属性（前缀 {@code seed.web.exception}）。
 */
@ConfigurationProperties(prefix = "seed.web.exception")
public class SeedWebExceptionProperties {

    /** 默认 500 兜底对外文案（不暴露底层异常细节）。 */
    public static final String DEFAULT_INTERNAL_ERROR_MESSAGE = "Internal server error";

    private boolean enabled = true;                                                     // 是否启用统一全局异常处理器
    private boolean includeValidationDetails = true;                                    // 参数校验失败时是否在 data 中返回字段错误明细 Map
    private String defaultInternalErrorMessage = DEFAULT_INTERNAL_ERROR_MESSAGE;        // 未预期 500 异常与加解密异常的对外兜底提示文案

    public boolean isEnabled() {
        return this.enabled;
    }

    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
    }

    public boolean isIncludeValidationDetails() {
        return this.includeValidationDetails;
    }

    public void setIncludeValidationDetails(boolean includeValidationDetails) {
        this.includeValidationDetails = includeValidationDetails;
    }

    public String getDefaultInternalErrorMessage() {
        return this.defaultInternalErrorMessage;
    }

    public void setDefaultInternalErrorMessage(String defaultInternalErrorMessage) {
        this.defaultInternalErrorMessage = (defaultInternalErrorMessage == null || defaultInternalErrorMessage.isBlank())
                ? DEFAULT_INTERNAL_ERROR_MESSAGE
                : defaultInternalErrorMessage.strip();
    }
}
