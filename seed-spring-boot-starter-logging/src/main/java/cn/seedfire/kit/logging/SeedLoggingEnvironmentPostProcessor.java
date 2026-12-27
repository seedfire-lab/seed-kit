package cn.seedfire.kit.logging;

import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;

import org.springframework.boot.EnvironmentPostProcessor;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.context.config.ConfigDataEnvironmentPostProcessor;
import org.springframework.core.Ordered;
import org.springframework.core.env.ConfigurableEnvironment;
import org.springframework.core.env.MapPropertySource;

/**
 * 双环境日志格式自动切换后置处理器。
 *
 * <p>在配置数据加载完成后以最低优先级注入默认日志配置（不覆盖用户显式配置）：
 * <ul>
 *   <li>当 {@code seed.logging.format=json}，或 {@code auto} 模式下激活 {@code docker}/{@code prod} Profile 时，
 *       自动启用 {@link SeedJsonLogFormatter} 单行 JSON 输出至 {@code stdout}；</li>
 *   <li>其余本地开发态默认启用带 {@code traceId} 与 {@code %logger{40}} 的彩色单行可读文本。</li>
 * </ul>
 */
public class SeedLoggingEnvironmentPostProcessor implements EnvironmentPostProcessor, Ordered {

    static final String PROPERTY_SOURCE_NAME = "seedLoggingDefaults";    // 最低优先级默认属性源名称

    static final String DEFAULT_CONSOLE_PATTERN =
            "%clr(%d{HH:mm:ss.SSS}){faint} [%clr(%5p)] [%clr(%X{traceId:-}){cyan}] "
                    + "[%clr(%t){faint}] %clr(%logger{40}){blue} - %m%n%wEx";

    private static final String PROP_LOGGING_ENABLED = "seed.logging.enabled";                    // 日志基线总开关属性键
    private static final String PROP_LOGGING_FORMAT = "seed.logging.format";                      // 输出格式属性键
    private static final String PROP_STRUCTURED_CONSOLE = "logging.structured.format.console";    // Spring Boot 结构化日志配置键
    private static final String PROP_CONSOLE_PATTERN = "logging.pattern.console";                 // Spring Boot 控制台文本格式配置键

    @Override
    public void postProcessEnvironment(ConfigurableEnvironment environment, SpringApplication application) {
        Boolean enabled = environment.getProperty(PROP_LOGGING_ENABLED, Boolean.class, Boolean.TRUE);
        if (!Boolean.TRUE.equals(enabled)) {
            return;
        }

        Map<String, Object> defaultProperties = new LinkedHashMap<>();
        if (shouldUseJsonFormat(environment)) {
            defaultProperties.put(PROP_STRUCTURED_CONSOLE, SeedJsonLogFormatter.class.getName());
        } else {
            defaultProperties.put(PROP_CONSOLE_PATTERN, DEFAULT_CONSOLE_PATTERN);
        }

        // 必须使用 addLast 而非 addFirst，确保业务侧 application.yml / 环境变量 / 命令行显式配置永远优先
        environment.getPropertySources().addLast(new MapPropertySource(PROPERTY_SOURCE_NAME, defaultProperties));
    }

    @Override
    public int getOrder() {
        return ConfigDataEnvironmentPostProcessor.ORDER + 10;
    }

    private static boolean shouldUseJsonFormat(ConfigurableEnvironment environment) {
        var configuredFormat = environment.getProperty(PROP_LOGGING_FORMAT, "auto")
                .strip()
                .toLowerCase(Locale.ROOT);
        return switch (configuredFormat) {
            case "json" -> true;
            case "console" -> false;
            default -> hasContainerOrProdProfile(environment.getActiveProfiles());
        };
    }

    private static boolean hasContainerOrProdProfile(String[] activeProfiles) {
        for (String profile : activeProfiles) {
            if (profile == null) {
                continue;
            }
            var normalizedProfile = profile.strip().toLowerCase(Locale.ROOT);
            if ("docker".equals(normalizedProfile) || "prod".equals(normalizedProfile)) {
                return true;
            }
        }
        return false;
    }
}
