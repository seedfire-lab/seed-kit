package cn.seedfire.kit.core.text;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.Test;

class SqlPatternsTest {

    @Test
    void escapesLikeWildcardsAndBuildsPatterns() {
        assertThat(SqlPatterns.escapeLike(null)).isNull();
        assertThat(SqlPatterns.escapeLike("abc")).isEqualTo("abc");
        assertThat(SqlPatterns.escapeLike("100%_\\test")).isEqualTo("100\\%\\_\\\\test");
        assertThat(SqlPatterns.escapeLike("50%_!x", '!')).isEqualTo("50!%!_!!x");

        assertThat(SqlPatterns.containsLike("  seed_pay%  ")).isEqualTo("%seed\\_pay\\%%");
        assertThat(SqlPatterns.containsLike("   ")).isNull();
        assertThat(SqlPatterns.containsLike(null)).isNull();

        assertThat(SqlPatterns.startsWithLike("  ak_sg ")).isEqualTo("ak\\_sg%");
        assertThat(SqlPatterns.startsWithLike("")).isNull();
        assertThat(SqlPatterns.startsWithLike(null)).isNull();
    }

    @Test
    void rejectsIllegalCustomEscapeCharacters() {
        assertThatThrownBy(() -> SqlPatterns.escapeLike("abc", '%')).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> SqlPatterns.escapeLike("abc", '_')).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> SqlPatterns.escapeLike("abc", '\0')).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> SqlPatterns.escapeLike("abc", ' ')).isInstanceOf(IllegalArgumentException.class);
    }
}
