package cn.seedfire.kit.web.exception;

import java.util.Map;

/**
 * 可选的 Bean Validation {@code ConstraintViolationException} 提取策略。
 *
 * <p>通过包内策略解耦，避免在未引入 {@code jakarta.validation-api} 的纯 MVC 项目中触发类加载异常，
 * 同时让整个 Starter 仅保留唯一的 {@link SeedWebExceptionHandler}，彻底消除多个 Advice 之间的排序不确定性。
 */
@FunctionalInterface
interface ConstraintViolationExtractor {

    /**
     * 若异常属于 Bean Validation 约束违例，提取“字段/参数路径 → 错误消息”映射；否则返回 {@code null}。
     *
     * @param ex 待识别异常
     * @return 字段错误映射（命中约束违例时非 {@code null}），未命中返回 {@code null}
     */
    Map<String, String> extract(Throwable ex);
}
