package cn.seedfire.kit.logging;

import java.util.ArrayList;
import java.util.List;

import org.springframework.core.env.Environment;

import cn.seedfire.kit.core.security.LogMessageSanitizer;
import cn.seedfire.kit.core.security.SensitiveDataSanitizer;

/**
 * 统一从 {@link SeedLoggingProperties} 或 {@link Environment} 构建 {@link LogMessageSanitizer} 的包内工厂，
 * 保证 Spring Bean 装配与 {@link SeedJsonLogFormatter}（容器启动前由日志系统实例化）使用同一套配置解析逻辑。
 */
final class SeedLogSanitizerFactory {

    private SeedLogSanitizerFactory() {
    }

    static LogMessageSanitizer fromProperties(SeedLoggingProperties properties) {
        if (properties == null) {
            return LogMessageSanitizer.defaults();
        }
        SensitiveDataSanitizer.Builder structuredBuilder = SensitiveDataSanitizer.builder();
        List<String> extraKeys = properties.getAdditionalSensitiveKeys();
        if (extraKeys != null && !extraKeys.isEmpty()) {
            structuredBuilder.additionalKeys(extraKeys);
        }
        return LogMessageSanitizer.builder()
                .structuredSanitizer(structuredBuilder.build())
                .maxMessageBytes(properties.getMaxMessageBytes())
                .maxStackTraceBytes(properties.getMaxStackTraceBytes())
                .maskPhoneNumbers(properties.isMaskPhoneNumbers())
                .maskIdCards(properties.isMaskIdCards())
                .maskAuthTokens(properties.isMaskAuthTokens())
                .build();
    }

    static LogMessageSanitizer fromEnvironment(Environment environment) {
        if (environment == null) {
            return LogMessageSanitizer.defaults();
        }
        SeedLoggingProperties properties = new SeedLoggingProperties();
        String extraKeys = environment.getProperty("seed.logging.additional-sensitive-keys");
        if (extraKeys != null && !extraKeys.isBlank()) {
            List<String> keys = new ArrayList<>();
            for (String key : extraKeys.split(",")) {
                if (!key.isBlank()) {
                    keys.add(key.strip());
                }
            }
            properties.setAdditionalSensitiveKeys(keys);
        }
        Integer maxMsg = environment.getProperty("seed.logging.max-message-bytes", Integer.class);
        if (maxMsg != null && maxMsg > 0) {
            properties.setMaxMessageBytes(maxMsg);
        }
        Integer maxStack = environment.getProperty("seed.logging.max-stack-trace-bytes", Integer.class);
        if (maxStack != null && maxStack > 0) {
            properties.setMaxStackTraceBytes(maxStack);
        }
        Boolean maskPhone = environment.getProperty("seed.logging.mask-phone-numbers", Boolean.class);
        if (maskPhone != null) {
            properties.setMaskPhoneNumbers(maskPhone);
        }
        Boolean maskId = environment.getProperty("seed.logging.mask-id-cards", Boolean.class);
        if (maskId != null) {
            properties.setMaskIdCards(maskId);
        }
        Boolean maskAuth = environment.getProperty("seed.logging.mask-auth-tokens", Boolean.class);
        if (maskAuth != null) {
            properties.setMaskAuthTokens(maskAuth);
        }
        return fromProperties(properties);
    }
}
