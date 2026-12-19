# SeedKit（星火工具集）

面向 Java 17+ 后端的轻量级通用工具集与 Spring Boot Starter（`cn.seedfire`），坚持**零冗余依赖、纯 JDK 内核优先、Servlet 与 WebFlux 物理隔离、渐进式沉淀**。

## 特性与设计原则

- **JDK 17 编译基线**：以 `--release 17` 编译，无缝兼容 JDK 17 / 21 / 25 运行时。
- **纯 JDK 零依赖内核**：`seed-core` 通过 `maven-enforcer-plugin` 强制禁止引入任何非 `test` 第三方依赖。
- **纯净 BOM 与物理隔离**：`seed-bom` 仅托管 `cn.seedfire:seed-*` 自身模块，零第三方 BOM 污染；`seed-spring-boot-starter-webflux` 在构建期强制禁止传递引入 Servlet / Spring MVC 依赖。
- **Spring Boot 4.2 基线**：Starter 模块面向 Spring Boot 4.2+ 构建，复用原生 `StructuredLogFormatter`、`JsonWriter` 与 Micrometer Context Propagation，无额外 JSON / AOP 依赖。
- **开源协议**：Apache License 2.0。

## 模块说明

| 模块 | 坐标 | 说明 | 状态 |
| :--- | :--- | :--- | :--- |
| `seed-bom` | `cn.seedfire:seed-bom` | 依赖版本清单（BOM，零第三方污染） | 已就绪 |
| `seed-core` | `cn.seedfire:seed-core` | 纯 JDK 17 零依赖核心工具 | 已就绪 |
| `seed-spring-boot-starter-logging` | `cn.seedfire:seed-spring-boot-starter-logging` | 统一单行 JSON 结构化日志、脱敏截断与异步/定时任务 MDC 透传 | 已就绪 |
| `seed-spring-boot-starter-web` | `cn.seedfire:seed-spring-boot-starter-web` | Servlet（Spring MVC）`X-Trace-Id` 过滤器与 `RestClient` 出口透传 | 已就绪 |
| `seed-spring-boot-starter-webflux` | `cn.seedfire:seed-spring-boot-starter-webflux` | WebFlux `X-Trace-Id`、Micrometer 跨线程 MDC 传播与 `WebClient` 出口透传 | 已就绪 |
| `seed-resilience` | `cn.seedfire:seed-resilience` | 基于 Caffeine 的本地防爆破与限流组件 | 规划中 |
| `seed-spring-boot-starter-redis` | `cn.seedfire:seed-spring-boot-starter-redis` | Redis 分布式锁 / 防重放封装 | 规划中 |

## 快速开始

在业务项目的 `pom.xml` 中引入 BOM 并按需选择模块：

```xml
<dependencyManagement>
    <dependencies>
        <dependency>
            <groupId>cn.seedfire</groupId>
            <artifactId>seed-bom</artifactId>
            <version>0.2.0</version>
            <type>pom</type>
            <scope>import</scope>
        </dependency>
    </dependencies>
</dependencyManagement>

<dependencies>
    <!-- 纯 JDK 工具内核 -->
    <dependency>
        <groupId>cn.seedfire</groupId>
        <artifactId>seed-core</artifactId>
    </dependency>

    <!-- 统一日志基线（Spring Boot 4.2+） -->
    <dependency>
        <groupId>cn.seedfire</groupId>
        <artifactId>seed-spring-boot-starter-logging</artifactId>
    </dependency>

    <!-- Servlet 服务选 web；响应式网关选 webflux（二选一） -->
    <dependency>
        <groupId>cn.seedfire</groupId>
        <artifactId>seed-spring-boot-starter-web</artifactId>
    </dependency>
</dependencies>
```

### 统一日志基线用法（`seed-spring-boot-starter-logging`）

- **零配置双环境切换**：激活 `docker` 或 `prod` Profile 时自动启用 `SeedJsonLogFormatter` 输出单行 JSON 至 `stdout`；本地开发态默认输出带 `traceId` 与 `%logger{40}` 的彩色单行可读文本。
- **可选配置项**（`application.yml`）：

```yaml
seed:
  logging:
    format: auto                 # auto | json | console
    service: seednotify-backend  # 默认取 spring.application.name
    env: prod                    # 默认按 prod/docker/demo 优先取激活 Profile
    max-message-bytes: 8192
    max-stack-trace-bytes: 4096
    additional-sensitive-keys:
      - cvv
      - pin
```

> 说明：`SeedJsonLogFormatter` 由 Spring Boot 日志系统在容器初始化前实例化，脱敏与截断配置直接读取 `seed.logging.*`（不经由自定义 `LogMessageSanitizer` Spring Bean 覆盖）。存量 Spring Boot 2.x / 3.x 早期项目（如若依系）可在 `logback-spring.xml` 中 `<include resource="logback-seed-compat.xml"/>` 获取基础单行 JSON 对齐（不含自动脱敏）。

### 全链路 `X-Trace-Id` 用法（`web` / `webflux`）

- **Servlet（`seed-spring-boot-starter-web`）**：自动注册 `TraceIdFilter` 与 `RestClientCustomizer`（`spring-boot-restclient` 在类路径时生效）。
- **WebFlux（`seed-spring-boot-starter-webflux`）**：自动注册 `MdcTraceThreadLocalAccessor`（`traceId`/`spanId`）并开启 `Hooks.enableAutomaticContextPropagation()`，同时装配 `TraceIdWebFilter` 与 `WebClientCustomizer`（`spring-boot-webclient` 在类路径时生效）。边缘网关若自管入口过滤器，可配置 `seed.webflux.trace.filter-enabled=false` 仅保留跨线程 MDC 传播与出口透传。

### 当前已包含能力（`seed-core`）

- **`Ulid`**（`cn.seedfire.kit.core.id.Ulid`）：26 位 Crockford Base32 编码的 ULID 生成、校验与时间戳解析。
- **`Enums`**（`cn.seedfire.kit.core.enums.Enums`）：面向配置/持久化字符串的安全枚举解析，非法值快速失败并附带允许值清单。
- **`SecretValue`**（`cn.seedfire.kit.core.security.SecretValue`）：敏感值包装器，`toString()` 固定输出 `[REDACTED]`，防止密钥/Token 在日志或 `record` 中意外泄露。
- **`AesGcmEnvelopeCipher`**（`cn.seedfire.kit.core.crypto.AesGcmEnvelopeCipher`）：AES-256-GCM 多版本密钥环信封加解密（12B 随机 IV + 128-bit Tag + AAD 强绑定）。
- **`CanonicalRequestSigner`**（`cn.seedfire.kit.core.crypto.CanonicalRequestSigner`）：6 行规范化 HTTP 请求签名串（RFC 3986 Query 规范化）与常量时间 HMAC-SHA256 验签。
- **`SensitiveDataSanitizer`**（`cn.seedfire.kit.core.security.SensitiveDataSanitizer`）：支持自定义敏感键与掩码的 Query / JSON / Form 摘要脱敏器。
- **`LogMessageSanitizer`**（`cn.seedfire.kit.core.security.LogMessageSanitizer`）：复用 `SensitiveDataSanitizer` 与 `TextTruncators` 的日志正文/堆栈脱敏截断器，热路径零正则预判，覆盖 JSON、KV、`Authorization`/`Bearer`/`Basic`、裸 JWT、中国大陆手机号（含 `+86`）与 18 位身份证号。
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
