package cn.seedfire.kit.logging;

import java.util.Map;

import org.slf4j.MDC;
import org.springframework.core.task.TaskDecorator;

/**
 * 异步任务 MDC 透传装饰器（适用于 {@code @Async} 与业务线程池）。
 *
 * <p>提交任务时快照父线程的 MDC 上下文，在工作线程执行前恢复，并在 {@code finally} 中
 * 还原工作线程进入前的原始 MDC（避免线程池复用串号，也兼容 {@code CallerRunsPolicy} 同线程回退执行）。
 */
public class MdcTaskDecorator implements TaskDecorator {

    @Override
    public Runnable decorate(Runnable runnable) {
        Map<String, String> parentContext = MDC.getCopyOfContextMap();
        return () -> {
            Map<String, String> previous = MDC.getCopyOfContextMap();
            try {
                if (parentContext == null || parentContext.isEmpty()) {
                    MDC.clear();
                } else {
                    MDC.setContextMap(parentContext);
                }
                runnable.run();
            } finally {
                if (previous == null || previous.isEmpty()) {
                    MDC.clear();
                } else {
                    MDC.setContextMap(previous);
                }
            }
        };
    }
}
