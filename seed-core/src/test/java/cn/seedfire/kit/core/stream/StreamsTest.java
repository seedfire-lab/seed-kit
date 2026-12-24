package cn.seedfire.kit.core.stream;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.function.Function;
import java.util.stream.IntStream;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * {@link Streams} 单元测试。
 */
class StreamsTest {

    @Test
    @DisplayName("ofNullable 安全处理 null 与空集合")
    void ofNullableHandlesNullAndEmpty() {
        assertThat(Streams.ofNullable(null)).isEmpty();
        assertThat(Streams.ofNullable(List.of())).isEmpty();
        assertThat(Streams.ofNullable(List.of("a", "b"))).containsExactly("a", "b");
    }

    @Test
    @DisplayName("distinctBy 严格保持首次出现顺序，支持 null 键与 null 元素并返回不可变列表")
    void distinctByPreservesOrderAndHandlesNulls() {
        List<UserItem> users = List.of(
                new UserItem("u1", "deptA", "first-u1"),
                new UserItem(null, "deptA", "first-null"),
                new UserItem("u2", "deptB", "first-u2"),
                new UserItem("u1", "deptC", "dup-u1"),
                new UserItem(null, "deptB", "dup-null"));

        List<UserItem> distinct = Streams.distinctBy(users, UserItem::id);
        assertThat(distinct)
                .extracting(UserItem::label)
                .containsExactly("first-u1", "first-null", "first-u2");
        assertThatThrownBy(() -> distinct.add(new UserItem("u3", "deptC", "x")))
                .isInstanceOf(UnsupportedOperationException.class);

        // 集合本身包含 null 元素且映射到相同键时，不因 putIfAbsent 语义被后续元素覆盖
        List<String> withNullElements = Arrays.asList(null, "other", null);
        List<String> distinctNullElem = Streams.distinctBy(withNullElements, item -> item == null ? "NULL" : "NULL");
        assertThat(distinctNullElem).containsExactly((String) null);

        assertThat(Streams.distinctBy(null, Object::toString)).isEmpty();
        assertThat(Streams.distinctBy(List.of(), Object::toString)).isEmpty();
        assertThatThrownBy(() -> Streams.distinctBy(users, null))
                .isInstanceOf(NullPointerException.class);
    }

    @Test
    @DisplayName("distinctByKeys 支持多属性组合键、null 键值与并行流去重")
    void distinctByKeysSupportsCompositeAndNulls() {
        List<UserItem> users = List.of(
                new UserItem("u1", "deptA", "1"),
                new UserItem("u1", "deptB", "2"),
                new UserItem("u1", "deptA", "3-dup"),
                new UserItem("u1", null, "4-null-dept"),
                new UserItem("u1", null, "5-null-dept-dup"),
                new UserItem(null, null, "6-both-null"),
                new UserItem(null, null, "7-both-null-dup"));

        List<UserItem> result = users.stream()
                .filter(Streams.distinctByKeys(UserItem::id, UserItem::dept))
                .toList();

        assertThat(result)
                .extracting(UserItem::label)
                .containsExactly("1", "2", "4-null-dept", "6-both-null");

        // 并行流去重正确性（不要求顺序，但数量与唯一键集合必须严格正确）
        List<Integer> parallelSource = new ArrayList<>();
        IntStream.range(0, 500).forEach(i -> {
            parallelSource.add(i % 50);
            parallelSource.add(i % 50);
        });
        List<Integer> parallelResult = parallelSource.parallelStream()
                .filter(Streams.distinctByKeys(Function.identity()))
                .toList();
        assertThat(parallelResult).hasSize(50).doesNotHaveDuplicates();
    }

    @Test
    @DisplayName("distinctByKeys 空参、null 与外部数组篡改防护")
    void distinctByKeysValidationAndDefensiveCopy() {
        assertThatThrownBy(() -> Streams.distinctByKeys())
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> Streams.distinctByKeys((Function<UserItem, ?>[]) null))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> Streams.distinctByKeys(UserItem::id, null))
                .isInstanceOf(NullPointerException.class);

        @SuppressWarnings("unchecked")
        Function<UserItem, ?>[] extractors = new Function[]{(Function<UserItem, ?>) UserItem::id};
        var predicate = Streams.distinctByKeys(extractors);
        extractors[0] = UserItem::dept; // 尝试篡改外部数组不应影响已构造的谓词

        List<UserItem> filtered = List.of(
                        new UserItem("u1", "d1", "first"),
                        new UserItem("u1", "d2", "second"))
                .stream()
                .filter(predicate)
                .toList();
        assertThat(filtered).extracting(UserItem::label).containsExactly("first");
    }

    private record UserItem(
            String id,       // 用户 ID（允许为 null）
            String dept,     // 部门编码（允许为 null）
            String label     // 测试标签
    ) {
    }
}
