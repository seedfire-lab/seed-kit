package cn.seedfire.kit.core.stream;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Function;
import java.util.function.Predicate;
import java.util.stream.Stream;

/**
 * 集合流与按属性保序去重工具（纯 JDK 零依赖）。
 *
 * @since 0.5.1
 */
public final class Streams {

    private Streams() {
    }

    /** 将集合安全转为 {@link Stream}，{@code null} 或空集合返回 {@link Stream#empty()}。 */
    public static <T> Stream<T> ofNullable(Collection<T> collection) {
        if (collection == null || collection.isEmpty()) {
            return Stream.empty();
        }
        return collection.stream();
    }

    /**
     * 按指定属性提取器对集合去重，严格保留每个键首次出现的元素顺序并返回不可变列表。
     *
     * <p>支持 {@code keyExtractor} 返回 {@code null}（多个 {@code null} 键仅保留首个元素）；
     * 也安全兼容集合中包含 {@code null} 元素（此时需 {@code keyExtractor} 自身容忍 {@code null} 入参）。
     *
     * @param collection   原始集合（{@code null} 或空集合返回 {@link List#of()}）
     * @param keyExtractor 去重键提取器（非 {@code null}）
     * @param <T>          元素类型
     * @param <K>          去重键类型
     * @return 保序去重后的不可变列表
     * @throws NullPointerException {@code keyExtractor} 为 {@code null} 时抛出
     */
    public static <T, K> List<T> distinctBy(Collection<T> collection, Function<? super T, ? extends K> keyExtractor) {
        Objects.requireNonNull(keyExtractor, "keyExtractor must not be null");
        if (collection == null || collection.isEmpty()) {
            return List.of();
        }

        Set<K> seenKeys = new HashSet<>();
        List<T> deduplicatedItems = new ArrayList<>();
        for (T item : collection) {
            if (seenKeys.add(keyExtractor.apply(item))) {
                deduplicatedItems.add(item);
            }
        }
        return Collections.unmodifiableList(deduplicatedItems);
    }

    /**
     * 构造按一个或多个属性组合键去重的有状态 {@link Predicate}（适用于 {@link Stream#filter(Predicate)}）。
     *
     * <p><b>使用约束</b>：
     * <ul>
     *   <li>返回的谓词内部持有已见键集合，每次流操作必须独立创建实例，严禁跨流复用；</li>
     *   <li>用于顺序流时保留首次出现元素；用于并行流时仅保证去重正确性，不保证保留首次出现顺序；</li>
     *   <li>支持任意属性提取器返回 {@code null}。</li>
     * </ul>
     *
     * @param keyExtractors 一个或多个非 {@code null} 属性提取器
     * @param <T>           元素类型
     * @return 有状态去重谓词
     * @throws IllegalArgumentException {@code keyExtractors} 为 {@code null} 或空数组时抛出
     * @throws NullPointerException     任一提取器元素为 {@code null} 时抛出
     */
    @SafeVarargs
    public static <T> Predicate<T> distinctByKeys(Function<? super T, ?>... keyExtractors) {
        if (keyExtractors == null || keyExtractors.length == 0) {
            throw new IllegalArgumentException("keyExtractors must not be empty");
        }
        Function<? super T, ?>[] extractorsCopy = keyExtractors.clone();
        for (int i = 0; i < extractorsCopy.length; i++) {
            Objects.requireNonNull(extractorsCopy[i], "keyExtractors[" + i + "] must not be null");
        }

        Set<CompositeKey> seenCompositeKeys = ConcurrentHashMap.newKeySet();
        return item -> {
            Object[] keyValues = new Object[extractorsCopy.length];
            for (int i = 0; i < extractorsCopy.length; i++) {
                keyValues[i] = extractorsCopy[i].apply(item);
            }
            return seenCompositeKeys.add(new CompositeKey(Arrays.asList(keyValues)));
        };
    }

    /** 支持 {@code null} 成员的不可变组合键载体（由 {@link Arrays#asList} 包装规避 {@code List.of} 遇 {@code null} 抛 NPE）。 */
    private record CompositeKey(
            List<Object> values    // 各维度提取出的键值序列（允许含 null）
    ) {
    }
}
