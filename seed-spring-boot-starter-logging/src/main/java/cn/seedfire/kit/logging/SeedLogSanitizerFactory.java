package cn.seedfire.kit.logging;

import java.util.List;

import org.springframework.boot.context.properties.bind.Binder;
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

    static SeedLoggingProperties bindProperties(Environment environment) {
        if (environment == null) {
            return new SeedLoggingProperties();
        }
        return Binder.get(environment)
                .bind("seed.logging", SeedLoggingProperties.class)
                .orElseGet(SeedLoggingProperties::new);
    }

    static LogMessageSanitizer fromEnvironment(Environment environment) {
        if (environment == null) {
            return LogMessageSanitizer.defaults();
        }
        return fromProperties(bindProperties(environment));
    }
}
