package cn.seedfire.kit.logging.methodlog;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;
import java.util.List;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;
import org.springframework.aop.Advisor;
import org.springframework.aop.config.AopConfigUtils;
import org.springframework.aop.support.AopUtils;
import org.springframework.beans.factory.support.BeanDefinitionRegistry;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.FilteredClassLoader;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Import;
import org.springframework.context.annotation.ImportBeanDefinitionRegistrar;
import org.springframework.core.task.TaskDecorator;
import org.springframework.core.type.AnnotationMetadata;
import org.springframework.stereotype.Controller;
import org.springframework.util.ClassUtils;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import cn.seedfire.kit.core.audit.AuditLogSink;
import cn.seedfire.kit.core.security.LogMessageSanitizer;
import cn.seedfire.kit.logging.MdcTaskDecorator;
import cn.seedfire.kit.logging.SeedLoggingAutoConfiguration;
import cn.seedfire.kit.logging.audit.AsyncAuditLogDispatcher;
import cn.seedfire.kit.logging.audit.SeedAuditAutoConfiguration;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * {@link SeedMethodLogAutoConfiguration} 自动装配与代理兼容性验收测试。
 */
public class SeedMethodLogAutoConfigurationTest {

    private final ApplicationContextRunner contextRunner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(
                    SeedLoggingAutoConfiguration.class,
                    SeedAuditAutoConfiguration.class,
                    SeedMethodLogAutoConfiguration.class));

    @Test
    @DisplayName("验收 1/2：默认关闭零侵入，且测试类路径无 aspectjweaver 时开启即可生效")
    void disabledByDefaultAndWorksWithoutAspectJ() {
        assertThat(ClassUtils.isPresent("org.aspectj.weaver.Advice", getClass().getClassLoader())).isFalse();

        // 关闭状态下，即使存在残留非法配置也不阻断启动且不注册代理
        contextRunner
                .withUserConfiguration(SampleBeansConfiguration.class)
                .withPropertyValues("seed.logging.method-log.slow-error-ms=10", "seed.logging.method-log.slow-warn-ms=100")
                .run(context -> {
                    assertThat(context).hasNotFailed();
                    assertThat(context).doesNotHaveBean("seedMethodLogAdvisor");
                    assertThat(AopUtils.isAopProxy(context.getBean(DemoRestController.class))).isFalse();
                    assertThat(AopUtils.isAopProxy(context.getBean(PlainService.class))).isFalse();
                });

        // 开启后无需 AspectJ 即可生效，普通无注解 Bean 不被代理
        contextRunner
                .withUserConfiguration(SampleBeansConfiguration.class)
                .withPropertyValues("seed.logging.method-log.enabled=true")
                .run(context -> {
                    assertThat(context).hasNotFailed();
                    assertThat(context).hasBean("seedMethodLogAdvisor");
                    assertThat(AopUtils.isAopProxy(context.getBean(DemoRestController.class))).isTrue();
                    assertThat(AopUtils.isAopProxy(context.getBean(PlainService.class))).isFalse();
                    assertThat(AopUtils.isAopProxy(context.getBean(IgnoredController.class))).isFalse();
                });
    }

    @Test
    @DisplayName("验收 3：JDK 动态代理下接口与实现类双侧注解、实现优先、@LogIgnore 并集、双实现不串缓存与 final 边界")
    void jdkDynamicProxyDualSideAnnotationsAndNoCacheCrossTalk() {
        Logger implALogger = attachDebugLogger(DualApiImplA.class);
        Logger implBLogger = attachDebugLogger(DualApiImplB.class);
        ListAppender<ILoggingEvent> appenderA = startAppender(implALogger);
        ListAppender<ILoggingEvent> appenderB = startAppender(implBLogger);
        try {
            contextRunner
                    .withUserConfiguration(DualImplConfiguration.class)
                    .withPropertyValues(
                            "seed.logging.method-log.enabled=true",
                            "spring.aop.proxy-target-class=false")
                    .run(context -> {
                        DualApi apiA = context.getBean("dualApiA", DualApi.class);
                        DualApi apiB = context.getBean("dualApiB", DualApi.class);

                        // 验证未劫持代理策略，保持 JDK 动态代理
                        assertThat(AopUtils.isJdkDynamicProxy(apiA)).isTrue();
                        assertThat(AopUtils.isJdkDynamicProxy(apiB)).isTrue();

                        // 1) 实现类 @LogMethod(INFO) 覆盖接口 @LogMethod(DEBUG)，参数级 @LogIgnore 双侧并集生效
                        assertThat(apiA.handle("visible", "iface-secret", "impl-secret")).isEqualTo("A:visible");
                        assertThat(appenderA.list).hasSize(2);
                        assertThat(appenderA.list.get(0).getLevel()).isEqualTo(Level.INFO);
                        assertThat(appenderA.list.get(0).getFormattedMessage())
                                .contains("Enter DualApiImplA#handle")
                                .contains("\"visible\"")
                                .contains("<ignored>")
                                .doesNotContain("iface-secret")
                                .doesNotContain("impl-secret");

                        // 2) 同接口第二个实现类 B 无方法覆写注解 -> 继承接口 @LogMethod(DEBUG)，与 A 缓存隔离不串扰
                        assertThat(apiB.handle("b-val", "s1", "s2")).isEqualTo("B:b-val");
                        assertThat(appenderB.list).hasSize(2);
                        assertThat(appenderB.list.get(0).getLevel()).isEqualTo(Level.DEBUG);
                        assertThat(appenderB.list.get(0).getFormattedMessage())
                                .contains("Enter DualApiImplB#handle")
                                .doesNotContain("s1");

                        // 3) 接口侧 @LogIgnore 与实现侧 @LogIgnore 并集跳过
                        appenderA.list.clear();
                        appenderB.list.clear();
                        assertThat(apiA.ignoredOnInterface("x")).isEqualTo("iface-ignored");
                        assertThat(apiA.ignoredOnImplOnly("x")).isEqualTo("impl-ignored");
                        assertThat(apiB.ignoredOnImplOnly("y")).isEqualTo("b-logged:y");
                        assertThat(appenderA.list).isEmpty();
                        assertThat(appenderB.list).hasSize(2);

                        // 4) CGLIB 下 final 方法无法代理的边界验证
                        FinalMethodService finalBean = context.getBean(FinalMethodService.class);
                        assertThat(finalBean.finalMethod("x")).isEqualTo("final:x");
                    });
        } finally {
            implALogger.detachAppender(appenderA);
            implBLogger.detachAppender(appenderB);
        }
    }

    @Test
    @DisplayName("补充验收 1（P1-1）：默认 CGLIB（proxy-target-class=true）下，接口方法/参数级 @LogMethod 与 @LogIgnore 双侧生效")
    void cglibProxySupportsInterfaceAnnotationsAndIgnoredParameters() {
        Logger implALogger = attachDebugLogger(DualApiImplA.class);
        Logger implBLogger = attachDebugLogger(DualApiImplB.class);
        ListAppender<ILoggingEvent> appenderA = startAppender(implALogger);
        ListAppender<ILoggingEvent> appenderB = startAppender(implBLogger);
        try {
            contextRunner
                    .withUserConfiguration(ForceCglibConfiguration.class, DualImplConfiguration.class)
                    .withPropertyValues("seed.logging.method-log.enabled=true")
                    .run(context -> {
                        DualApi apiA = context.getBean("dualApiA", DualApi.class);
                        DualApi apiB = context.getBean("dualApiB", DualApi.class);

                        assertThat(AopUtils.isCglibProxy(apiA)).isTrue();
                        assertThat(AopUtils.isCglibProxy(apiB)).isTrue();

                        // 实现类 B 无任何方法注解，仍能通过接口 @LogMethod(DEBUG) 命中并按接口参数级 @LogIgnore 屏蔽 ifaceSecret
                        assertThat(apiB.handle("cglib-b", "iface-secret-b", "impl-arg-b")).isEqualTo("B:cglib-b");
                        assertThat(appenderB.list).hasSize(2);
                        assertThat(appenderB.list.get(0).getLevel()).isEqualTo(Level.DEBUG);
                        assertThat(appenderB.list.get(0).getFormattedMessage())
                                .contains("Enter DualApiImplB#handle")
                                .contains("\"cglib-b\"")
                                .contains("<ignored>")
                                .doesNotContain("iface-secret-b");

                        // 实现类 A 同时具备实现侧 @LogMethod(INFO) 与双侧参数级 @LogIgnore，实现级别优先且双侧参数均隐藏
                        assertThat(apiA.handle("cglib-a", "iface-secret-a", "impl-secret-a")).isEqualTo("A:cglib-a");
                        assertThat(appenderA.list).hasSize(2);
                        assertThat(appenderA.list.get(0).getLevel()).isEqualTo(Level.INFO);
                        assertThat(appenderA.list.get(0).getFormattedMessage())
                                .contains("Enter DualApiImplA#handle")
                                .doesNotContain("iface-secret-a")
                                .doesNotContain("impl-secret-a");

                        // 接口方法级 @LogIgnore 在 CGLIB 模式下同样完整跳过
                        appenderA.list.clear();
                        appenderB.list.clear();
                        assertThat(apiA.ignoredOnInterface("x")).isEqualTo("iface-ignored");
                        assertThat(apiB.ignoredOnInterface("y")).isEqualTo("b-iface-ignored");
                        assertThat(appenderA.list).isEmpty();
                        assertThat(appenderB.list).isEmpty();
                    });
        } finally {
            implALogger.detachAppender(appenderA);
            implBLogger.detachAppender(appenderB);
        }
    }

    @Test
    @DisplayName("补充验收 2（P1-2/P3-1）：Controller 贴 @LogMethod(logResult=FALSE) 仍继承 INFO，且 private @LogMethod 不创建代理")
    void controllerLogMethodRetainsControllerLevelAndPrivateMethodNotProxied() {
        Logger controllerLogger = attachDebugLogger(DemoRestController.class);
        ListAppender<ILoggingEvent> appender = startAppender(controllerLogger);
        try {
            contextRunner
                    .withUserConfiguration(SampleBeansConfiguration.class)
                    .withPropertyValues("seed.logging.method-log.enabled=true")
                    .run(context -> {
                        DemoRestController controller = context.getBean(DemoRestController.class);
                        assertThat(controller.queryWithoutResultLog("k1")).isEqualTo("large-payload");

                        assertThat(appender.list).hasSize(2);
                        assertThat(appender.list.get(0).getLevel()).isEqualTo(Level.INFO);
                        assertThat(appender.list.get(1).getLevel()).isEqualTo(Level.INFO);
                        assertThat(appender.list.get(1).getFormattedMessage())
                                .startsWith("Exit DemoRestController#queryWithoutResultLog outcome=OK elapsedMs=")
                                .doesNotContain("result=")
                                .doesNotContain("large-payload");

                        // 仅在 private 方法标注 @LogMethod 的 Bean 不应被创建无用代理
                        assertThat(AopUtils.isAopProxy(context.getBean(PrivateOnlyLogService.class))).isFalse();
                    });
        } finally {
            controllerLogger.detachAppender(appender);
        }
    }

    @Test
    @DisplayName("补充验收 3/4：FilteredClassLoader 真实无 Jackson 隔离、单一 Binder 无悬空 Bean 与 slow-warn-ms=0 合法组合")
    void noJacksonClassLoaderAndValidSlowErrorOnlyConfig() {
        contextRunner
                .withClassLoader(new FilteredClassLoader("tools.jackson"))
                .withUserConfiguration(SampleBeansConfiguration.class)
                .withPropertyValues(
                        "seed.logging.method-log.enabled=true",
                        "seed.logging.method-log.slow-warn-ms=0",
                        "seed.logging.method-log.slow-error-ms=500")
                .run(context -> {
                    assertThat(context).hasNotFailed();
                    assertThat(context).hasBean("seedMethodLogAdvisor");
                    assertThat(context).doesNotHaveBean(SeedMethodLogProperties.class);

                    DemoRestController controller = context.getBean(DemoRestController.class);
                    assertThat(AopUtils.isAopProxy(controller)).isTrue();
                    assertThat(controller.ping("no-jackson", "secret")).isEqualTo("pong:no-jackson");
                });
    }

    @Test
    @DisplayName("验收 4：组合元注解 Controller 识别、方法级 @LogIgnore 跳过与参数级 @LogIgnore")
    void controllerMetaAnnotationAndMethodIgnore() {
        Logger controllerLogger = attachDebugLogger(DemoRestController.class);
        ListAppender<ILoggingEvent> appender = startAppender(controllerLogger);
        try {
            contextRunner
                    .withUserConfiguration(SampleBeansConfiguration.class)
                    .withPropertyValues("seed.logging.method-log.enabled=true")
                    .run(context -> {
                        DemoRestController controller = context.getBean(DemoRestController.class);
                        assertThat(controller.ping("hello", "top-secret")).isEqualTo("pong:hello");
                        assertThat(controller.healthCheck()).isEqualTo("UP");

                        assertThat(appender.list).hasSize(2);
                        assertThat(appender.list.get(0).getLevel()).isEqualTo(Level.INFO);
                        assertThat(appender.list.get(0).getFormattedMessage())
                                .contains("Enter DemoRestController#ping args=msg=\"hello\", secret=<ignored>")
                                .doesNotContain("top-secret");
                        assertThat(appender.list.get(1).getFormattedMessage())
                                .contains("Exit DemoRestController#ping outcome=OK elapsedMs=")
                                .contains("result=\"pong:hello\"");
                    });
        } finally {
            controllerLogger.detachAppender(appender);
        }
    }

    @Test
    @DisplayName("验收 6：非法配置启动期 fail-fast 抛出 IllegalArgumentException")
    void failsFastOnInvalidConfiguration() {
        contextRunner
                .withPropertyValues(
                        "seed.logging.method-log.enabled=true",
                        "seed.logging.method-log.slow-warn-ms=5000",
                        "seed.logging.method-log.slow-error-ms=1000")
                .run(context -> {
                    assertThat(context).hasFailed();
                    assertThat(context.getStartupFailure())
                            .hasRootCauseInstanceOf(IllegalArgumentException.class)
                            .hasRootCauseMessage(
                                    "seed.logging.method-log.slow-error-ms (1000) must be greater than or equal to slow-warn-ms (5000)");
                });

        contextRunner
                .withPropertyValues(
                        "seed.logging.method-log.enabled=true",
                        "seed.logging.method-log.max-arg-bytes=32")
                .run(context -> {
                    assertThat(context).hasFailed();
                    assertThat(context.getStartupFailure())
                            .hasRootCauseInstanceOf(IllegalArgumentException.class);
                });
    }

    @Test
    @DisplayName("验收 14：无 not eligible for auto-proxying 警告，且与 AsyncAuditLogDispatcher / MdcTaskDecorator 和谐共存")
    void noNotEligibleWarningAndCoexistsWithAuditAndMdc() {
        Logger bppCheckerLogger = (Logger) LoggerFactory.getLogger(
                "org.springframework.context.support.PostProcessorRegistrationDelegate$BeanPostProcessorChecker");
        Level previousLevel = bppCheckerLogger.getLevel();
        bppCheckerLogger.setLevel(Level.INFO);
        ListAppender<ILoggingEvent> bppAppender = startAppender(bppCheckerLogger);
        try {
            contextRunner
                    .withUserConfiguration(CoexistenceConfiguration.class)
                    .withPropertyValues("seed.logging.method-log.enabled=true")
                    .run(context -> {
                        assertThat(context).hasNotFailed();
                        assertThat(context).hasSingleBean(Advisor.class);
                        assertThat(context).hasSingleBean(LogMessageSanitizer.class);
                        assertThat(context).hasSingleBean(TaskDecorator.class);
                        assertThat(context.getBean(TaskDecorator.class)).isInstanceOf(MdcTaskDecorator.class);
                        assertThat(context).hasSingleBean(AsyncAuditLogDispatcher.class);

                        List<String> notEligibleLogs = bppAppender.list.stream()
                                .map(ILoggingEvent::getFormattedMessage)
                                .filter(msg -> msg.contains("not eligible for"))
                                .toList();
                        assertThat(notEligibleLogs).isEmpty();
                    });

            // 当 seed.logging.enabled=false 时，method-log 仍可独立生效并安全回退默认脱敏器
            contextRunner
                    .withUserConfiguration(SampleBeansConfiguration.class)
                    .withPropertyValues(
                            "seed.logging.enabled=false",
                            "seed.logging.method-log.enabled=true")
                    .run(context -> {
                        assertThat(context).hasNotFailed();
                        assertThat(context).doesNotHaveBean(LogMessageSanitizer.class);
                        assertThat(context).hasBean("seedMethodLogAdvisor");
                        DemoRestController controller = context.getBean(DemoRestController.class);
                        assertThat(AopUtils.isAopProxy(controller)).isTrue();
                        assertThat(controller.ping("standalone", "secret")).isEqualTo("pong:standalone");
                    });
        } finally {
            bppCheckerLogger.detachAppender(bppAppender);
            bppCheckerLogger.setLevel(previousLevel);
        }
    }

    private static Logger attachDebugLogger(Class<?> clazz) {
        Logger logger = (Logger) LoggerFactory.getLogger(clazz);
        logger.setLevel(Level.DEBUG);
        return logger;
    }

    private static ListAppender<ILoggingEvent> startAppender(Logger logger) {
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        logger.addAppender(appender);
        return appender;
    }

    /** 模拟零 Web 依赖的 @RestController 组合元注解（元标注 @Controller）。 */
    @Target(ElementType.TYPE)
    @Retention(RetentionPolicy.RUNTIME)
    @Controller
    @interface SimulatedRestController {
    }

    @Configuration(proxyBeanMethods = false)
    static class SampleBeansConfiguration {

        @Bean
        DemoRestController demoRestController() {
            return new DemoRestController();
        }

        @Bean
        PlainService plainService() {
            return new PlainService();
        }

        @Bean
        IgnoredController ignoredController() {
            return new IgnoredController();
        }

        @Bean
        PrivateOnlyLogService privateOnlyLogService() {
            return new PrivateOnlyLogService();
        }
    }

    @Configuration(proxyBeanMethods = false)
    @Import(ForceCglibRegistrar.class)
    static class ForceCglibConfiguration {
    }

    static class ForceCglibRegistrar implements ImportBeanDefinitionRegistrar {

        @Override
        public void registerBeanDefinitions(AnnotationMetadata importingClassMetadata, BeanDefinitionRegistry registry) {
            AopConfigUtils.registerAutoProxyCreatorIfNecessary(registry);
            AopConfigUtils.forceAutoProxyCreatorToUseClassProxying(registry);
        }
    }

    @Configuration(proxyBeanMethods = false)
    static class CoexistenceConfiguration {

        @Bean
        AuditLogSink auditLogSink() {
            return events -> {
            };
        }

        @Bean
        DemoRestController demoRestController() {
            return new DemoRestController();
        }
    }

    @Configuration(proxyBeanMethods = false)
    static class DualImplConfiguration {

        @Bean
        DualApi dualApiA() {
            return new DualApiImplA();
        }

        @Bean
        DualApi dualApiB() {
            return new DualApiImplB();
        }

        @Bean
        FinalMethodService finalMethodService() {
            return new FinalMethodService();
        }
    }

    @SimulatedRestController
    public static class DemoRestController {

        public String ping(String msg, @LogIgnore String secret) {
            return "pong:" + msg;
        }

        @LogIgnore("health check")
        public String healthCheck() {
            return "UP";
        }

        @LogMethod(logResult = LogMethod.TriState.FALSE)
        public String queryWithoutResultLog(String key) {
            return "large-payload";
        }
    }

    static class PrivateOnlyLogService {

        @LogMethod
        private String internalOnly() {
            return "private";
        }

        public String normalPublic() {
            return internalOnly();
        }
    }

    @SimulatedRestController
    @LogIgnore
    static class IgnoredController {

        public String ignoredEndpoint() {
            return "ignored";
        }
    }

    static class PlainService {

        public String echo(String value) {
            return value;
        }
    }

    interface DualApi {

        @LogMethod(level = LogMethod.Level.DEBUG)
        String handle(String visible, @LogIgnore String ifaceSecret, String implSecret);

        @LogIgnore
        @LogMethod(level = LogMethod.Level.INFO)
        String ignoredOnInterface(String value);

        @LogMethod(level = LogMethod.Level.INFO)
        String ignoredOnImplOnly(String value);
    }

    static class DualApiImplA implements DualApi {

        @Override
        @LogMethod(level = LogMethod.Level.INFO)
        public String handle(String visible, String ifaceSecret, @LogIgnore String implSecret) {
            return "A:" + visible;
        }

        @Override
        public String ignoredOnInterface(String value) {
            return "iface-ignored";
        }

        @Override
        @LogIgnore
        public String ignoredOnImplOnly(String value) {
            return "impl-ignored";
        }
    }

    static class DualApiImplB implements DualApi {

        @Override
        public String handle(String visible, String ifaceSecret, String implSecret) {
            return "B:" + visible;
        }

        @Override
        public String ignoredOnInterface(String value) {
            return "b-iface-ignored";
        }

        @Override
        public String ignoredOnImplOnly(String value) {
            return "b-logged:" + value;
        }
    }

    @LogMethod
    static class FinalMethodService {

        public final String finalMethod(String value) {
            return "final:" + value;
        }
    }
}
