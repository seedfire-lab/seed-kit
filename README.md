# SeedKit（星火工具集）

面向 Java 17+ 后端的轻量级通用工具集与框架脚手架（`cn.seedfire`），坚持**零冗余依赖、纯 JDK 内核优先、渐进式沉淀**。

## 特性与设计原则

- **JDK 17 编译基线**：以 `--release 17` 编译，无缝兼容 JDK 17 / 21 / 25 运行时。
- **纯 JDK 零依赖内核**：`seed-core` 通过 `maven-enforcer-plugin` 强制禁止引入任何非 `test` 第三方依赖。
- **模块化隔离**：通过 `seed-bom` 统一管理版本；后续 Spring MVC、WebFlux、Redis 适配层物理拆分，避免依赖冲突。
- **开源协议**：Apache License 2.0。

## 模块说明

| 模块 | 坐标 | 说明 | 状态 |
| :--- | :--- | :--- | :--- |
| `seed-bom` | `cn.seedfire:seed-bom` | 依赖版本清单（BOM） | 已就绪 |
| `seed-core` | `cn.seedfire:seed-core` | 纯 JDK 17 零依赖核心工具 | Phase 0 |
| `seed-resilience` | `cn.seedfire:seed-resilience` | 基于 Caffeine 的本地防爆破与限流组件 | 规划中 |
| `seed-spring-boot-starter-web` | `cn.seedfire:seed-spring-boot-starter-web` | Spring MVC 自动装配 | 规划中 |
| `seed-spring-boot-starter-webflux` | `cn.seedfire:seed-spring-boot-starter-webflux` | WebFlux 响应式专用适配 | 规划中 |
| `seed-spring-boot-starter-redis` | `cn.seedfire:seed-spring-boot-starter-redis` | Redis 分布式锁 / 防重放封装 | 规划中 |

## 快速开始

在业务项目的 `pom.xml` 中引入 BOM 与 `seed-core`：

```xml
<dependencyManagement>
    <dependencies>
        <dependency>
            <groupId>cn.seedfire</groupId>
            <artifactId>seed-bom</artifactId>
            <version>0.1.0-SNAPSHOT</version>
            <type>pom</type>
            <scope>import</scope>
        </dependency>
    </dependencies>
</dependencyManagement>

<dependencies>
    <dependency>
        <groupId>cn.seedfire</groupId>
        <artifactId>seed-core</artifactId>
    </dependency>
</dependencies>
```

### 当前已包含能力（`seed-core`）

- **`Ulid`**（`cn.seedfire.kit.core.id.Ulid`）：26 位 Crockford Base32 编码的 ULID 生成、校验与时间戳解析。
- **`SecretValue`**（`cn.seedfire.kit.core.security.SecretValue`）：敏感值包装器，`toString()` 固定输出 `[REDACTED]`，防止密钥/Token 在日志或 `record` 中意外泄露。
- **`Enums`**（`cn.seedfire.kit.core.enums.Enums`）：面向配置/持久化字符串的安全枚举解析，非法值快速失败并附带允许值清单。

## 本地构建

```bash
mvn clean verify
```
