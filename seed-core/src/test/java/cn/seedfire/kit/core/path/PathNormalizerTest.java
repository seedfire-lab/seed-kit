package cn.seedfire.kit.core.path;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class PathNormalizerTest {

    @Test
    @DisplayName("cleanSlashes 合并连续斜杠、补齐前导斜杠并去掉尾斜杠")
    void cleanSlashesNormalizesPath() {
        assertThat(PathNormalizer.cleanSlashes(null)).isEqualTo("/");
        assertThat(PathNormalizer.cleanSlashes("   ")).isEqualTo("/");
        assertThat(PathNormalizer.cleanSlashes("/")).isEqualTo("/");
        assertThat(PathNormalizer.cleanSlashes("///")).isEqualTo("/");
        assertThat(PathNormalizer.cleanSlashes("api//v1/users/")).isEqualTo("/api/v1/users");
        assertThat(PathNormalizer.cleanSlashes("users/123")).isEqualTo("/users/123");
    }

    @Test
    @DisplayName("normalize 正确归并数字 ID、UUID、ULID、长随机串且不误伤普通接口名")
    void normalizeCollapsesDynamicSegments() {
        assertThat(PathNormalizer.normalize("/api/v1/users/12345/orders/678"))
                .isEqualTo("/api/v1/users/{id}/orders/{id}");
        assertThat(PathNormalizer.normalize("/api/items/550e8400-e29b-41d4-a716-446655440000"))
                .isEqualTo("/api/items/{uuid}");
        assertThat(PathNormalizer.normalize("/api/traces/01JQ7Z4X9M2K8P3V6N5R7T8W9Y"))
                .isEqualTo("/api/traces/{key}");
        assertThat(PathNormalizer.normalize("/api/oauth2/sha256/v2/status"))
                .isEqualTo("/api/oauth2/sha256/v2/status");
        assertThat(PathNormalizer.normalize("/api/users/{userId}/profile"))
                .isEqualTo("/api/users/{userId}/profile");
        assertThat(PathNormalizer.normalize("no-leading-slash/99"))
                .isEqualTo("/no-leading-slash/{id}");
    }

    @Test
    @DisplayName("treatAsStaticAsset 开启时折叠子目录静态资源并保留根目录单文件")
    void normalizeCollapsesStaticAssetsWhenEnabled() {
        assertThat(PathNormalizer.normalize("/assets/index-D4x8k2.js", true, 255))
                .isEqualTo("/assets/*.js");
        assertThat(PathNormalizer.normalize("/favicon.ico", true, 255))
                .isEqualTo("/favicon.ico");
        assertThat(PathNormalizer.normalize("/api/v1/report.json", false, 255))
                .isEqualTo("/api/v1/report.json");
    }

    @Test
    @DisplayName("toSafeKey 与 boundLength 覆盖 null/blank、短 maxLength 边界及 SHA-256 防碰撞截断")
    void safeKeyAndBoundLengthHandleBoundaries() {
        assertThat(PathNormalizer.toSafeKey(null)).isEqualTo("/");
        assertThat(PathNormalizer.toSafeKey("   ")).isEqualTo("/");
        assertThat(PathNormalizer.toSafeKey("/api/a:b c\nd")).isEqualTo("/api/a_b_c_d");

        // maxLength <= 13 时严格遵守长度上限
        assertThat(PathNormalizer.boundLength("/api/very/long/path", 0)).isEmpty();
        assertThat(PathNormalizer.boundLength("/api/very/long/path", -5)).isEmpty();
        assertThat(PathNormalizer.boundLength("/api/very/long/path", 10)).isEqualTo("/api/very/");
        assertThat(PathNormalizer.boundLength("/api/very/long/path", 13)).hasSize(13);
        assertThat(PathNormalizer.boundLength("/api/very/long/path", 14)).hasSize(14).contains("#");

        String prefix = "/api/" + "segment/".repeat(20);
        String boundedA = PathNormalizer.boundLength(prefix + "alpha", 64);
        String boundedB = PathNormalizer.boundLength(prefix + "beta", 64);
        assertThat(boundedA).hasSize(64).contains("#");
        assertThat(boundedB).hasSize(64).contains("#");
        assertThat(boundedA).isNotEqualTo(boundedB);
    }
}
