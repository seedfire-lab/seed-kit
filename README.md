# SeedKit（星火工具集）

面向 Java 17+ 后端的轻量级通用工具集与框架脚手架（`cn.seedfire`），坚持**零冗余依赖、纯 JDK 内核优先、渐进式沉淀**。

## 特性与设计原则

- **JDK 17 编译基线**：以 `--release 17` 编译，无缝兼容 JDK 17 / 21 / 25 运行时。
- **纯 JDK 零依赖内核**：`seed-core` 通过 `maven-enforcer-plugin` 强制禁止引入任何非 `test` 第三方依赖。
- **模块化隔离**：通过 `seed-bom` 统一管理版本；后续本地容错、Spring MVC、WebFlux、Redis 适配层物理拆分，避免依赖冲突。
- **开源协议**：Apache License 2.0。

## 模块说明

| 模块 | 坐标 | 说明 | 状态 |
| :--- | :--- | :--- | :--- |
| `seed-bom` | `cn.seedfire:seed-bom` | 依赖版本清单（BOM） | 已就绪 |
| `seed-core` | `cn.seedfire:seed-core` | 纯 JDK 17 零依赖核心工具 | Phase 0/1 |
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
- **`Enums`**（`cn.seedfire.kit.core.enums.Enums`）：面向配置/持久化字符串的安全枚举解析，非法值快速失败并附带允许值清单。
- **`SecretValue`**（`cn.seedfire.kit.core.security.SecretValue`）：敏感值包装器，`toString()` 固定输出 `[REDACTED]`，防止密钥/Token 在日志或 `record` 中意外泄露。
- **`AesGcmEnvelopeCipher`**（`cn.seedfire.kit.core.crypto.AesGcmEnvelopeCipher`）：AES-256-GCM 多版本密钥环信封加解密（12B 随机 IV + 128-bit Tag + AAD 强绑定）。
- **`CanonicalRequestSigner`**（`cn.seedfire.kit.core.crypto.CanonicalRequestSigner`）：6 行规范化 HTTP 请求签名串（RFC 3986 Query 规范化）与常量时间 HMAC-SHA256 验签。
- **`SensitiveDataSanitizer`**（`cn.seedfire.kit.core.security.SensitiveDataSanitizer`）：支持自定义敏感键与掩码的 Query / JSON / Form 摘要脱敏器。
- **`TextTruncators`**（`cn.seedfire.kit.core.text.TextTruncators`）：UTF-8 多字节边界与 UTF-16 代理对安全截断工具。
- **`IncrementalSseLineParser`**（`cn.seedfire.kit.core.stream.IncrementalSseLineParser`）：有界内存、跨 Chunk UTF-8 安全的增量 SSE 行解析器与 TTFT 打点。
- **`TraceIds`**（`cn.seedfire.kit.core.trace.TraceIds`）：统一 `X-Trace-Id` / MDC 常量，复用 `Ulid.next()` 生成 26 位时间有序 TraceId，提供防日志注入的外部 TraceId 校验与清洗。
- **`IpAddresses`**（`cn.seedfire.kit.core.net.IpAddresses`）：不触发 DNS 解析的 IPv4/IPv6 字面量校验、解析与规范化工具。
- **`CidrRule`**（`cn.seedfire.kit.core.net.CidrRule`）：不可变 IPv4/IPv6 通用按位 CIDR 匹配规则（自动清零主机位保证等价网段 `canonical` / `equals` 一致）。
- **`ForwardedIpResolver`**（`cn.seedfire.kit.core.net.ForwardedIpResolver`）：零 Web 容器依赖的防伪造真实客户端 IP 提取器，支持单 IP/CIDR 可信代理白名单、`X-Real-IP` 优先与 `X-Forwarded-For` 从右向左跳过可信代理。
- **`PathNormalizer`**（`cn.seedfire.kit.core.path.PathNormalizer`）：请求路径规范化与动态段归并（`{id}`/`{uuid}`/`{key}`）、可选静态资源折叠、安全键转换与 SHA-256 防碰撞限长截断。

## 本地构建

```bash
mvn clean verify
```
