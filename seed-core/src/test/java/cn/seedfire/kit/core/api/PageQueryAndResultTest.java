package cn.seedfire.kit.core.api;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import org.junit.jupiter.api.Test;

class PageQueryAndResultTest {

    @Test
    void pageQueryNormalizesBoundsInCompactConstructorAndComputesSafeOffset() {
        assertThat(PageQuery.defaults()).isEqualTo(new PageQuery(1, 20));
        assertThat(PageQuery.of(null, null)).isEqualTo(new PageQuery(1, 20));
        // 直接走 canonical constructor（模拟 Spring MVC 绑定）同样触发边界归一
        assertThat(new PageQuery(0, 0)).isEqualTo(new PageQuery(1, 20));
        assertThat(new PageQuery(-5, -10)).isEqualTo(new PageQuery(1, 20));
        assertThat(new PageQuery(3, 99999)).isEqualTo(new PageQuery(3, PageQuery.MAX_SIZE));

        assertThat(new PageQuery(1, 20).offset()).isEqualTo(0L);
        assertThat(new PageQuery(3, 20).offset()).isEqualTo(40L);
        // 大页码不发生 int 乘法溢出
        assertThat(new PageQuery(100_000_000, 100).offset()).isEqualTo(9_999_999_900L);
    }

    @Test
    void pageResultNormalizesDefensivelyAndCalculatesPagesWithoutOverflow() {
        List<String> mutable = new ArrayList<>(List.of("a", "b"));
        PageResult<String> result = PageResult.of(mutable, 45L, new PageQuery(2, 20));
        mutable.add("c");

        assertThat(result.records()).containsExactly("a", "b");
        assertThat(result.totalPages()).isEqualTo(3L);
        assertThat(result.hasNext()).isTrue();

        PageResult<String> lastPage = PageResult.of(List.of("x"), 40L, 2, 20);
        assertThat(lastPage.totalPages()).isEqualTo(2L);
        assertThat(lastPage.hasNext()).isFalse();

        // 空记录、负总数、非法页码/条数防御性归一
        PageResult<String> normalized = new PageResult<>(null, -10L, 0, -1);
        assertThat(normalized.records()).isEmpty();
        assertThat(normalized.total()).isEqualTo(0L);
        assertThat(normalized.page()).isEqualTo(1);
        assertThat(normalized.size()).isEqualTo(PageQuery.DEFAULT_SIZE);
        assertThat(normalized.totalPages()).isEqualTo(0L);
        assertThat(normalized.hasNext()).isFalse();

        // 响应出参允许大于 PageQuery.MAX_SIZE，避免 records.size() > size 自相矛盾
        PageResult<String> largePage = PageResult.of(List.of("a"), 500L, 1, 500);
        assertThat(largePage.size()).isEqualTo(500);
        assertThat(largePage.totalPages()).isEqualTo(1L);

        // Long.MAX_VALUE 不发生 (total + size - 1) 溢出
        PageResult<String> huge = PageResult.of(List.of("a"), Long.MAX_VALUE, 1, 20);
        assertThat(huge.totalPages()).isGreaterThan(0L);
        assertThat(huge.hasNext()).isTrue();

        // List.copyOf 拒绝 null 元素
        List<String> withNull = Arrays.asList("a", null);
        assertThatThrownBy(() -> PageResult.of(withNull, 2L, 1, 20))
                .isInstanceOf(NullPointerException.class);
    }
}
