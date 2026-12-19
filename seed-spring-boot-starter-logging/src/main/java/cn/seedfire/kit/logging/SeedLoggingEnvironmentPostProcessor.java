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

    static final String PROPERTY_SOURCE_NAME = "seedLoggingDefaults";

    static final String DEFAULT_CONSOLE_PATTERN =
            "%clr(%d{HH:mm:ss.SSS}){faint} [%clr(%5p)] [%clr(%X{traceId:-}){cyan}] "
                    + "[%clr(%t){faint}] %clr(%logger{40}){blue} - %m%n%wEx";

    @Override
    public void postProcessEnvironment(ConfigurableEnvironment environment, SpringApplication application) {
        Boolean enabled = environment.getProperty("seed.logging.enabled", Boolean.class, Boolean.TRUE);
        if (!Boolean.TRUE.equals(enabled)) {
            return;
        }

        Map<String, Object> defaults = new LinkedHashMap<>();
        if (shouldUseJsonFormat(environment)) {
            defaults.put("logging.structured.format.console", SeedJsonLogFormatter.class.getName());
        } else {
            defaults.put("logging.pattern.console", DEFAULT_CONSOLE_PATTERN);
        }

        if (!defaults.isEmpty()) {
            // 必须使用 addLast 而非 addFirst，确保业务侧 application.yml / 环境变量 / 命令行显式配置永远优先
            environment.getPropertySources().addLast(new MapPropertySource(PROPERTY_SOURCE_NAME, defaults));
        }
    }

    private static boolean shouldUseJsonFormat(ConfigurableEnvironment environment) {
        String configured = environment.getProperty("seed.logging.format", "auto");
        String normalized = configured.strip().toLowerCase(Locale.ROOT);
        if ("json".equals(normalized)) {
            return true;
        }
        if ("console".equals(normalized)) {
            return false;
        }
        for (String profile : environment.getActiveProfiles()) {
            if (profile == null) {
                continue;
            }
            String p = profile.strip().toLowerCase(Locale.ROOT);
            if ("docker".equals(p) || "prod".equals(p)) {
                return true;
            }
        }
        return false;
    }

    @Override
    public int getOrder() {
        return ConfigDataEnvironmentPostProcessor.ORDER + 10;
    }
}
