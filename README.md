# SeedKit（星火工具集）

面向 Java 17+ 后端的轻量级通用工具集与 Spring Boot Starter（`cn.seedfire`），坚持**零冗余依赖、纯 JDK 内核优先、Servlet 与 WebFlux 物理隔离、渐进式沉淀**。

## 特性与设计原则

- **JDK 17 编译基线**：以 `--release 17` 编译，无缝兼容 JDK 17 / 21 / 25 运行时。
- **纯 JDK 零依赖内核**：`seed-core` 通过 `maven-enforcer-plugin` 强制禁止引入任何非 `test` 第三方依赖。
- **纯净 BOM 与物理隔离**：`seed-bom` 仅托管 `cn.seedfire:seed-*` 自身模块，零第三方 BOM 污染；`seed-spring-boot-starter-webflux` 与 `seed-spring-boot-starter-redis` 在构建期强制禁止传递引入 Servlet / Spring MVC 依赖。
- **Spring Boot 4.2 基线**：Starter 模块面向 Spring Boot 4.2+ 构建，复用原生 `StructuredLogFormatter`、`JsonWriter` 与 Micrometer Context Propagation，无额外 JSON / AOP 依赖。
- **开源协议**：Apache License 2.0。

## 模块说明

| 模块 | 坐标 | 说明 | 状态 |
| :--- | :--- | :--- | :--- |
| `seed-bom` | `cn.seedfire:seed-bom` | 依赖版本清单（BOM，零第三方污染） | 已就绪 |
| `seed-core` | `cn.seedfire:seed-core` | 纯 JDK 17 零依赖核心工具 | 已就绪 |
| `seed-spring-boot-starter-logging` | `cn.seedfire:seed-spring-boot-starter-logging` | 统一单行 JSON 结构化日志、脱敏截断、异步/定时任务 MDC 透传、有界异步审计基座与轻量方法日志切面 | 已就绪 |
| `seed-spring-boot-starter-web` | `cn.seedfire:seed-spring-boot-starter-web` | Servlet（Spring MVC）`X-Trace-Id` 透传、`ApiResponse` 补齐、兜底异常处理、HS256 JWT / Cookie 与双向 AK/SK 签名 | 已就绪 |
| `seed-spring-boot-starter-webflux` | `cn.seedfire:seed-spring-boot-starter-webflux` | WebFlux `X-Trace-Id`、Micrometer 跨线程 MDC 传播与 `WebClient` 出口透传 | 已就绪 |
| `seed-spring-boot-starter-redis` | `cn.seedfire:seed-spring-boot-starter-redis` | 无状态 Redis 命名空间前缀隔离、分布式锁、防重放/JWT 撤销、三态业务幂等与 Lua 滑动窗口频控 | 已就绪 |
| `seed-spring-boot-starter-auth` | `cn.seedfire:seed-spring-boot-starter-auth` | 轻量 Servlet 信任域接入、`Ed25519` `X-Seed-Context` 验签、三模式 SPI、`@CurrentUser`/`@CurrentAdmin`/`@RequiresPermission` 与启动期路径硬护栏 | 已就绪 |

## 快速开始

在业务项目的 `pom.xml` 中引入 BOM 并按需选择模块：

```xml
<dependencyManagement>
    <dependencies>
        <dependency>
            <groupId>cn.seedfire</groupId>
            <artifactId>seed-bom</artifactId>
            <version>0.5.3</version>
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

    <!-- 可选：无状态 Redis 治理基线（强制命名空间前缀 + 锁/幂等/防重放/限流） -->
    <dependency>
        <groupId>cn.seedfire</groupId>
        <artifactId>seed-spring-boot-starter-redis</artifactId>
    </dependency>

    <!-- 可选：Servlet 信任域认证与 B/C 端统一接入（零 Spring Security / 零 AspectJ / 零第三方 JWT 依赖） -->
    <dependency>
        <groupId>cn.seedfire</groupId>
        <artifactId>seed-spring-boot-starter-auth</artifactId>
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

#### 轻量方法与接口日志切面（`v0.5.1`，默认关闭、零 AspectJ 依赖）

- **零 AspectJ 侵入**：基于原生 `spring-aop`（`StaticMethodMatcherPointcut` + `MethodInterceptor`）实现，无需引入 `aspectjweaver`；默认 `enabled=false` 保障存量项目零侵入，不劫持宿主 `spring.aop.proxy-target-class` 代理策略。
- **匹配与注解**：开启后自动记录 `@Controller` / `@RestController` 的 `public` 方法出入口耗时；普通 Bean 方法按需标注 `@LogMethod`；通过 `@LogIgnore`（支持类、方法与单个参数，JDK 动态代理与 CGLIB 代理下接口/实现双侧并集均生效）排除健康检查、文件流或敏感入参；自动跳过流/容器对象及 DTO 内嵌 `byte[]`/`ByteBuffer`，并复用 `LogMessageSanitizer` 脱敏截断与慢调用 `WARN`/`ERROR` 自动升级。
- **参数名脱敏编译前提**：入参采用 `paramName=value` 格式并按 `LogMessageSanitizer` 预置/扩展的**精确敏感键名**触发脱敏；未继承 `spring-boot-starter-parent` 的宿主项目须在编译插件中开启 `-parameters` 参数才能保留真实参数名，否则标量敏感参数（如 `password`、`token`）请显式标注 `@LogIgnore` 或使用 `SecretValue` 包装。
- **配置项与高 QPS 调优提示**（`application.yml`）：

```yaml
seed:
  logging:
    method-log:
      enabled: false            # 总开关，默认关闭；开启后自动拦截 Controller 与 @LogMethod
      controller-enabled: true  # 开启总开关后默认自动记录 @Controller/@RestController
      controller-level: INFO    # DEBUG | INFO（高吞吐生产服务建议改为 DEBUG、关闭 log-result 或对高频接口加 @LogIgnore）
      method-level: DEBUG       # DEBUG | INFO（非 Controller 方法的 @LogMethod 默认级别；Controller 公共方法继承 controller-level）
      log-args: true            # 是否默认打印入参（paramName=value 格式，自动联动脱敏）
      log-result: true          # 是否默认打印返回值（void 方法自动省略）
      max-arg-bytes: 1024       # 整条入参 payload 总 UTF-8 截断上限 [64, 16384]
      max-result-bytes: 512     # 返回值 UTF-8 截断上限 [64, 16384]
      slow-warn-ms: 2000        # 慢调用 WARN 阈值（ms，0 关闭）
      slow-error-ms: 10000      # 慢调用 ERROR 阈值（ms，0 关闭，开启时须 >= slow-warn-ms）
```

### 全链路 `X-Trace-Id` 用法（`web` / `webflux`）

- **Servlet（`seed-spring-boot-starter-web`）**：自动注册 `TraceIdFilter` 与 `RestClientCustomizer`（`spring-boot-restclient` 在类路径时生效）。
- **WebFlux（`seed-spring-boot-starter-webflux`）**：自动注册 `MdcTraceThreadLocalAccessor`（`traceId`/`spanId`）并开启 `Hooks.enableAutomaticContextPropagation()`，同时装配 `TraceIdWebFilter` 与 `WebClientCustomizer`（`spring-boot-webclient` 在类路径时生效）。边缘网关若自管入口过滤器，可配置 `seed.webflux.trace.filter-enabled=false` 仅保留跨线程 MDC 传播与出口透传。

### 统一 API 响应与全局异常处理（`seed-core` + `seed-spring-boot-starter-web`）

#### 1. 响应与分页 JSON 契约

- **`ApiResponse<T>` 固定 5 字段**（`null` 值也保留；业务服务请勿全局配置 `spring.jackson.default-property-inclusion=non_null` 破坏该契约）：

| 字段 | 类型 | 说明 |
| :--- | :--- | :--- |
| `code` | `String` | 语义化状态码，成功固定为 `"OK"`，失败为 `CommonErrorCodes` 或业务码 |
| `message` | `String` | 面向调用方的提示文案，`ApiResponse.ok(...)` 默认为 `"OK"`，需自定义成功提示时使用 `ApiResponse.okWithMessage(...)` |
| `data` | `T` / `null` | 成功载荷或 4xx 轻量错误明细（无数据时为 `null`） |
| `traceId` | `String` / `null` | 链路追踪 ID；由 `SeedResponseBodyAdvice` 从 MDC 自动回填，无上下文时为 `null`（不伪造孤立 ULID） |
| `timestamp` | `Instant` | ISO-8601 UTC 时间戳，缺失时自动补齐 |

- **`PageQuery` / `PageResult<T>`**：`PageQuery` 在 compact constructor 中强制归一化（`page >= 1`、`1 <= size <= 200`），Spring MVC 参数绑定同样生效；`PageResult<T>` 固定输出 `records`、`total`、`page`、`size` 4 字段（`totalPages()`、`hasNext()` 与 `ApiResponse.success()` 均不以 `get`/`is` 开头，不污染 JSON）。

#### 2. Servlet 全局异常映射（`SeedWebExceptionHandler`）

所有错误响应均显式声明 `Content-Type: application/json`，按噪声级别分流日志：

| 异常类型 | HTTP 状态码 | `code` | `data` | 日志级别 |
| :--- | :--- | :--- | :--- | :--- |
| `SeedApiException` | `ex.httpStatus()` | `ex.errorCode()` | `4xx: ex.detail()`；`5xx: null`（屏蔽内部明细） | 5xx `ERROR` / 4xx `WARN` |
| `MethodArgumentNotValidException` / `BindException` / `HandlerMethodValidationException` / 可选 `ConstraintViolationException` | `400` | `VALIDATION_ERROR` | 字段错误 `Map`（受 `include-validation-details` 控制） | `WARN` |
| `HttpMessageNotReadableException` / `TypeMismatchException` / `ServletRequestBindingException` / `MissingServletRequestPartException` | `400` | `VALIDATION_ERROR` | `null` | `WARN` |
| `NoResourceFoundException` | `404` | `NOT_FOUND` | `null` | `DEBUG` |
| `HttpRequestMethodNotSupportedException` | `405` | `METHOD_NOT_ALLOWED` | `null` | `DEBUG` |
| `HttpMediaTypeNotAcceptableException` | `406` | `NOT_ACCEPTABLE` | `null` | `DEBUG` |
| `MaxUploadSizeExceededException` | `413` | `PAYLOAD_TOO_LARGE` | `null` | `WARN` |
| `HttpMediaTypeNotSupportedException` | `415` | `UNSUPPORTED_MEDIA_TYPE` | `null` | `DEBUG` |
| `ResponseStatusException` | `ex.getStatusCode()` | 按状态码映射语义码（4xx 透传 `reason` 或回退 HTTP 短语，5xx 统一脱敏） | `null` | 5xx `ERROR` / 404/405/406/415 `DEBUG` / 其余 4xx `WARN` |
| `CryptoException` | `500` | `CRYPTO_ERROR` | `null`（统一脱敏，日志记录 `reason()`） | `ERROR` |
| `Exception`（含未显式捕获的 `IllegalArgumentException`） | `500` | `INTERNAL_ERROR` | `null`（统一脱敏） | `ERROR` |

#### 3. 作用范围边界与双层 Advice 协作

- **作用范围**：`@RestControllerAdvice` 仅覆盖 `DispatcherServlet` 内 Handler 抛出的异常，不覆盖 Servlet Filter、Spring Security 认证/鉴权拒绝及容器级 `/error`；接入 Spring Security 的服务需在 `AuthenticationEntryPoint` / `AccessDeniedHandler` 中输出同一 `ApiResponse` 信封。
- **双层 Advice 协作与防 cause 链劫持**：Starter 自动注册最高优先级的 `SeedApiExceptionHandler`（`@Order(Ordered.HIGHEST_PRECEDENCE)`，仅处理 `SeedApiException`）与最低优先级的兜底处理器 `SeedWebExceptionHandler`（`@Order(Ordered.LOWEST_PRECEDENCE)`）。业务项目如需拦截持久层异常（如 PG 唯一/外键约束 `DataAccessException`）或领域专属异常，**显式标注中间优先级**：
  - 已显式包装为 `SeedApiException`（例如 `SeedApiException.serviceUnavailable("...", redisDataAccessEx)`）的异常会优先由 `SeedApiExceptionHandler` 按 503 输出，绝不会被业务 Advice 的 `@ExceptionHandler(DataAccessException.class)` 顺着 `cause` 链劫持退化为 500；
  - 未包装的原始持久层/业务异常照常进入业务高优先级 Advice，其余标准 MVC 4xx 与未预期异常回落至 `SeedWebExceptionHandler`。

```java
@RestControllerAdvice
@Order(Ordered.HIGHEST_PRECEDENCE + 10)
public class AppExceptionHandler {
    // 仅处理业务/持久层专属异常，其余异常自动回落至 SeedWebExceptionHandler
}
```

- **可选配置项**（`application.yml`）：

```yaml
seed:
  web:
    response:
      enrich-enabled: true                                # 默认开启成功路径 traceId/timestamp 自动补齐
    exception:
      enabled: true                                       # 默认开启兜底全局异常处理
      include-validation-details: true                    # 参数校验失败时是否在 data 返回字段错误 Map
      default-internal-error-message: "Internal server error" # 500 兜底文案，可按需覆盖为中文
```

### 轻量认证、Cookie 与开放 API 双向 AK/SK 签名（`seed-spring-boot-starter-web`，`v0.4.0`）

- **`Hs256JwtCodec` / `SessionCookieSupport`**（`cn.seedfire.kit.web.auth.*`）：
  - 基于 Jackson 3 `JsonMapper` 与纯 JDK `HmacSHA256`，校验密钥 `>= 32B`、`alg == "HS256"`、可选 `expectedIssuer`（`iss` 防同域跨服务串用）、秒级精度对齐、超长（>8KB）直接 401 拒绝及无状态 `revokedChecker` 与半程滑动续期 `shouldRenew`；
  - **401 语义错误码迁移提示**：过期令牌抛出 `401 TOKEN_EXPIRED`、已撤销令牌抛出 `401 TOKEN_REVOKED`、其余非法令牌抛出 `401 UNAUTHORIZED`；若存量前端仅按 `status === 401 && code === 'UNAUTHORIZED'` 触发登出跳转，请同步兼容 `TOKEN_EXPIRED` / `TOKEN_REVOKED` 或在业务认证门面层按需收敛；
  - `SessionCookieSupport` 强制 `HttpOnly=true`、拒绝 `SameSite=None + secure=false`、归一化子路径防串泄漏并校验 RFC 6265 Cookie 值字符集；`v0.5.3` 新增 `CookieSpec.domain`、`__Host-`/`__Secure-` 前缀不变量强护栏与 `hostLax` / `hostStrict` / `crossSubdomainLax` 快捷工厂。
- **开放 API 与内网 `/inner/**` 双向 AK/SK 签名**（`cn.seedfire.kit.web.signature.*`）：
  - 入站继承 `AbstractOpenApiSignatureFilter<P>` 并通过 `FilterRegistrationBean` 限定路径（如 `/open/*`，`setOrder(DEFAULT_FILTER_ORDER)` 晚于 `TraceIdFilter`），内置有界 `CachedBodyHttpServletRequest`（默认 10MB）、验签通过后再记 Nonce 防缓存污染、回调可抛 `SeedApiException` 区分 401/403/503，错误统一输出 5 字段 `ApiResponse`；
  - 出站在目标服务的 `RestClient` 显式挂载 `SeedSignatureClientHttpRequestInterceptor`（支持静态密钥或动态 `Supplier<SecretValue>`，与 `TraceIdClientHttpRequestInterceptor` 完全正交；`v0.5.3` 新增 `SeedSignatureHeaders.INNER_DEFAULTS` 与可选 `internalActorSupplier` 透传 `X-Seed-Internal-Actor`）。

```java
// 出站自动签名示例
RestClient notifyClient = RestClient.builder()
        .baseUrl("http://seednotify-backend:8100")
        .requestInterceptor(new SeedSignatureClientHttpRequestInterceptor(appKey, secretKey))
        .build();
```

### 有界异步审计基座（`seed-core` + `seed-spring-boot-starter-logging`，`v0.5.0`）

- **纯契约与自动装配解耦**：业务层只依赖 `seed-core` 的 `AuditEvent`（不可变标量 `payload` 上限 64 项、单值上限 4096 码元、拒绝 `NaN`/`Infinity` 与可变集合）并实现一个 `AuditLogSink` Bean；`SeedAuditAutoConfiguration` 检测到 `AuditLogSink` 后自动装配 `AsyncAuditLogDispatcher`，无 `AuditLogSink` 时零侵入、零后台线程。
- **零阻塞与停机排空**：业务线程仅补齐 MDC `traceId`/`service` 并入有界队列；后台守护线程执行有界 linger 攒批与 `payload` 敏感键掩码 + 512B 截断（保留非 `String` 标量类型）；满载/停机仅按限频输出纯元数据降级 `ERROR` 日志（严禁打印未脱敏 `payload`）；`SmartLifecycle` 相位为 `DEFAULT_PHASE - 3072`，确保在 Spring Boot 4.2 Web 容器排空后完成审计刷盘；存在 Micrometer 时自动上报 `seed_audit_events_published_total` / `flushed` / `dropped` 指标。
- **可选配置项**（`application.yml`）：

```yaml
seed:
  logging:
    audit:
      enabled: true                # 仅当容器存在 AuditLogSink Bean 时激活
      queue-capacity: 4096         # [64, 65536]
      batch-size: 100              # [1, 1000] 且须 <= queue-capacity
      flush-interval: 500ms        # [50ms, 60s] 有界 linger 攒批窗口
      shutdown-drain-timeout: 5s   # [100ms, 60s] 优雅停机排空超时
      sanitize-payload: true       # 关闭脱敏时仍保留 512B 截断防写爆
```

### 无状态 Redis 治理基线（`seed-spring-boot-starter-redis`，`v0.5.0` / `v0.5.2`）

- **强制命名空间前缀与输入防注入提示**：当容器存在 `StringRedisTemplate` 且 `seed.redis.enabled=true` 时，必须显式配置合法的 `seed.redis.key-prefix`（启动期 fail-fast；无 `StringRedisTemplate` 的 `@WebMvcTest` 等切片测试自动优雅退让）。`SeedRedisKeyPrefix.key(...)` 非末段严禁 `:` 防命名空间碰撞，末段允许 `:` 天然兼容 IPv6（如 `login:2001:db8::1`）与复合业务键；但仍严格拒绝空白、控制字符与 Redis Glob 通配符（`* ? [ ]`），**当 `bucket` / `lockName` 拼接不可信外部输入（如未清洗的 `X-Forwarded-For` 或登录表单 `username`）时，调用方须先做白名单校验或短哈希清洗，避免触发 `IllegalArgumentException` 演变为 500**。

```yaml
seed:
  redis:
    enabled: true
    key-prefix: "seednotify:"      # 必填，匹配 ^[a-z0-9][a-z0-9_-]{1,31}:?$
    lock:
      enabled: true                # 默认启用 @Locked 声明式分布式锁切面（零 AspectJ 依赖）
      advisor-order: 2147483597    # 默认 LOWEST_PRECEDENCE - 50（位于 @LogMethod 内层、@Transactional 外层）
      tx-guard: WARN               # 活跃事务内加锁检测：WARN（默认）| FAIL | OFF
      max-key-length: 160          # 业务 lockName 最大长度 [64, 512]，超长触发可读前缀 + SHA-256 截断
```

- **四件套组件与一致性边界**（均采用单 Key 原子操作/Lua，天然兼容 Redis Cluster，严格 **fail-closed** 透出 Spring `DataAccessException`）：
  - **`DistributedLock` 与 `@Locked`**（`cn.seedfire.kit.redis.lock.*`，`v0.5.2` 自 `SeedDistributedLock` 精简迁入）：`SET NX PX` + ULID `ownerToken` 原子解锁/续租、`System.nanoTime()` 单调时钟等待重试（`[0, 60s]`）、`LockHandle` 幂等 `close()`；新增零 AspectJ 声明式 `@Locked` 注解，支持只读 SpEL 动态键（启动期校验未知变量/漏写 `#`/不可代理修饰符，运行期拦截 `'order:' + #nullId` 空分段拼接）、非阻塞 `LockNotAcquiredException` / 等待超时 `LockTimeoutException`（提供 `userMessage()` 安全区分前端提示与内部 `lockName`）与定时任务 `FailStrategy.SKIP` 静默跳过，内置切面顺序与运行时活跃事务防呆护栏落实「锁外置、事务内置」；`executeWithLock`/`runWithLock`/`@Locked` 仅用于短任务，涉钱终态防重仍须由 PostgreSQL 唯一约束兜底。
  - **`SeedReplayStore`**：默认 11 分钟安全 TTL 的开放 API Nonce 原子去重（`tryAcquireNonce`）与 JWT `jti` 撤销（`revokeToken(AuthPrincipal)` 拒绝空 `tokenId`/`expireAt`、不反写已过期令牌、亚毫秒正 TTL 向上取整 `1ms`）。
  - **`SeedIdempotencyStore`**：单 Key 三态幂等状态机（`ACQUIRED` / `IN_PROGRESS` / `COMPLETED`），提供 `tryStart` / `renew` / `complete`（UTF-8 载荷上限 64KB，`null` 归一 `""`） / `release`；涉钱终态仍以数据库唯一约束为真相源。
  - **`SeedSlidingWindowRateLimiter`**：基于 Redis 服务端 `TIME` + `ZSET` 的原子滑动窗口限流，支持 `permits > 1` 的精确 `remaining` 与 `retryAfter` 计算及 `reset`。

```java
// 1. 声明式 @Locked（与 @Transactional 同用时，切面自动保证：先抢锁 -> 开启事务 -> 事务提交/回滚 -> 释放锁）
@Locked(key = "'bill:approve:' + #billId", leaseTime = "30s", waitTime = "3s", message = "账单正在审批中，请勿重复提交")
@Transactional
public void approveBill(long billId) {
    // 业务状态机流转（切忌在外层 @Transactional 内调用内层 @Locked 方法，避免锁提前释放或占着连接等锁）
}

// 2. 定时任务防重（未抢到锁静默跳过，不抛异常）
@Scheduled(cron = "0 */5 * * * ?")
@Locked(key = "reconcile:daily", leaseTime = "60s", onFail = Locked.FailStrategy.SKIP)
public void runDailyReconcile() {
    // 短任务防重执行（若任务耗时可能接近 leaseTime，请改用 DistributedLock.tryLock + 显式 renew）
}

// 3. Web 服务全局异常映射（在业务 AppExceptionHandler 中将抢锁冲突映射为 409，避免泄露内部 lockName）
@ExceptionHandler(LockAcquireException.class)
public ResponseEntity<ApiResponse<Void>> handleLockAcquire(LockAcquireException ex) {
    String prompt = ex.userMessage() != null ? ex.userMessage() : "操作正在处理中，请勿重复提交";
    return ResponseEntity.status(HttpStatus.CONFLICT)
            .body(ApiResponse.error(CommonErrorCodes.CONFLICT, prompt, null));
}

// 4. 衔接 v0.4.0 认证与签名钩子：将 Redis 故障显式映射为 503，避免退化为 500
@Override
protected boolean tryAcquireNonce(String appKey, String nonce) {
    try {
        return replayStore.tryAcquireNonce(appKey, nonce);
    } catch (DataAccessException ex) {
        throw SeedApiException.serviceUnavailable("Replay store unavailable", ex);
    }
}
```

### 信任域认证与 B/C 端统一接入（`seed-spring-boot-starter-auth`，`v0.5.3`）

- **轻量零重依赖**：基于纯 JDK 17+ `Ed25519`（`Ed25519ContextJwtCodec`）与 Spring 原生 `MethodInterceptor` 实现，构建期通过 `maven-enforcer-plugin` 强制禁止引入 `aspectjweaver`、`spring-security`、`nimbus-jose-jwt`/`jjwt` 与 `archunit`。
- **三模式平滑切换**：业务代码只依赖 `@CurrentUser`（支持 `required=false` 与 `Optional<SeedUserPrincipal>`）、`@CurrentAdmin`、`@RequiresPermission`（类+方法 AND 合并，`ALL`/`ANY`）、`@PermitAuthenticatedAdmin` 与 `SeedAuthContext`，在 `GATEWAY`（生态组网，JWKS 容错缓存 + 密钥轮换零抖动）、`STANDALONE`（宿主注册 `StandalonePrincipalResolver` + `AdminPermissionProvider`）与 `DEV_MOCK`（`prod`/`production` profile 自动阻断启动，默认关闭头覆盖）之间零代码改动切换。
- **Fail-Closed 硬护栏**：启动期 `TrustDomainPathGuard`（仅扫描注解式 `RequestMappingHandlerMapping`，函数式路由 `RouterFunction` 不在扫描范围内）执行强校验（六类前缀白名单、`/admin/**` 写接口权限声明、禁止非 `/admin/**` 误标 `@RequiresPermission`/`@PermitAuthenticatedAdmin`、`<app_code>:<resource>:<action>` 三段式权限码格式、跨信任域参数注解防误用，以及针对 `/inner/**` 漏挂验签的 `path-guard.inner-signature-check` 检测）；运行期 `SeedAuthFilter`（顺序 `TraceIdFilter + 5`，稳定排在业务签名过滤器 `+20` 之前）拦截路径穿越/编码分隔符/矩阵参数并对越界路径返回标准 JSON `404 NOT_FOUND`，`/public/**` 遇到过期上下文 JWT 时降级匿名并回写 `X-Seed-Auth-Hint: expired`。
- **内网 `/inner/**` 极薄验签基类**：提供 `AbstractInnerApiSignatureFilter`（实现 `Ordered` 默认 `+20`、固定 `SeedSignatureHeaders.INNER_DEFAULTS`、默认 `/inner` 前缀、验签通过后自动绑定 `SeedActor.service(serviceId)`、写入调用方属性 `ATTR_CALLER_SERVICE_ID` 与 `X-Seed-Internal-Actor` MDC 并在 `finally` 强制清理，`doFilterInternal` 为 `final`，子类通过 `onInnerAuthenticated` 扩展）。
- **使用红线与容器适配提示**：
  - **严禁裸读 `X-Seed-Context`**：业务代码统一通过 `@CurrentUser` / `@CurrentAdmin` / `SeedAuthContext` 获取主体，不得直接读取原始 `X-Seed-Context` 请求头；
  - **异步/SSE 上下文约定**：`SeedAuthFilter` 仅在初次 `REQUEST` 派发验签一次（长耗时请求与 SSE 不受 60s JWT 过期影响）；`Callable` / `SseEmitter` / 异步线程池必须由入口取出 `SeedActor` 后显式传递，不得依赖 `ThreadLocal` 继承；
  - **`DEV_MOCK` 游客态说明**：`/public/**` 默认模拟游客匿名态（便于测试 `@CurrentUser(required = false)` 为 `null` 的分支）；如需模拟已登录用户，可开启 `allow-header-override: true` 并传 `X-Seed-Mock-User`；
  - **非 Tomcat 容器适配**：若宿主服务使用 **Jetty** 等容器（如 `SeedAdmin`），因 `starter-auth → starter-web → spring-boot-starter-webmvc` 会传递引入 `spring-boot-starter-tomcat`，请在宿主 `pom.xml` 中显式排除 `spring-boot-starter-tomcat`。

```java
@RestController
public class DemoOrderController {

    // 公开免登（可选登录，未登录注入 null 或 Optional.empty()）
    @GetMapping("/public/items/{id}")
    public ApiResponse<String> detail(@CurrentUser(required = false) SeedUserPrincipal user,
                                      @PathVariable String id) { ... }

    // C 端强认证（ptype == USER）
    @GetMapping("/c/orders")
    public ApiResponse<String> myOrders(@CurrentUser SeedUserPrincipal user) { ... }

    // B 端强认证 + 三段式权限码（首段必须匹配 seed.auth.app-code）
    @PostMapping("/admin/orders/audit")
    @RequiresPermission("seedpay:order:audit")
    public ApiResponse<Void> audit(@CurrentAdmin SeedAdminPrincipal admin) { ... }
}

// 内网 /inner/** 验签过滤器推荐注册方式（继承 AbstractInnerApiSignatureFilter）
@Bean
FilterRegistrationBean<MyInnerSignatureFilter> innerSignatureFilterReg(MyInnerSignatureFilter filter) {
    var reg = new FilterRegistrationBean<>(filter);
    reg.addUrlPatterns("/inner/*");
    reg.setOrder(filter.getOrder()); // 默认 HIGHEST_PRECEDENCE + 20（晚于 SeedAuthFilter 的 +15）
    return reg;
}
```

- **配置项说明**（`application.yml`）：

```yaml
seed:
  auth:
    enabled: true                                                # 总开关
    mode: GATEWAY                                                # GATEWAY | STANDALONE | DEV_MOCK
    app-code: seedpay                                            # 必填，开源通用标识 ^[a-z][a-z0-9_-]{1,31}$
    c-login-url: /hub/login                                      # C 端 401 data.loginUrl（代码中默认为 /login，可根据实际需求覆盖，如这里/hub/login）
    admin-login-url: /admin/login                                # B 端 401 data.loginUrl
    gateway:
      jwks-uri: http://seedgate-engine:9090/.well-known/jwks.json # GATEWAY 模式必填（无硬编码默认，防隐式绑定拓扑）
      expected-issuer: seed-gate                                 # 期望 JWT iss（默认 seed-gate，可按需覆盖）
      jwks-cache-ttl: 10m                                        # [1m, 24h]
      jwks-refresh-cooldown: 30s                                 # 未知无效 kid 负缓存与失败退避时长
      clock-skew: 10s                                            # [0s, 60s]
    admin-permission:
      enabled: true                                              # false 时容器须提供自定义 AdminPermissionProvider Bean
      base-url: http://seedadmin-backend:8190                    # 启用远程拉取时必填（无硬编码默认）
      app-key: seedpay                                           # 写入 X-Seed-Service-Id
      secret-key: ${SEEDADMIN_INNER_SEEDPAY_SECRET}
      cache-ttl: 60s                                             # [5s, 5m]
      cache-max-size: 10000
      timeout: 1500ms                                            # connect=min(timeout,1s), read=timeout
    path-guard:
      enabled: true                                              # 启动期硬校验 + 运行期越界 404 兜底
      exclude-patterns: ["/actuator/health/**", "/actuator/prometheus", "/error", "/.well-known/**"]
      inner-signature-check: WARN                                # /inner/** 漏挂验签检测：WARN | FAIL | OFF
    dev-mock:
      user-id: dev-user-001
      admin-id: "1"
      permissions: ["*:*:*"]
      data-scope: ALL
      allow-header-override: false                               # 默认关闭，开启时启动打印 WARN
```

### 当前已包含能力（`seed-core`）

- **`AuditEvent` / `AuditLogSink`**（`cn.seedfire.kit.core.audit.*`）：纯 JDK 零依赖不可变审计事件契约（标量 `payload` 防并发污染与超限拦截）与批量下沉 SPI。
- **`SeedEventEnvelope<T>`**（`cn.seedfire.kit.core.event.SeedEventEnvelope`）：纯 JDK 零依赖跨服务统一事件信封泛型 `record`（紧凑构造器严格校验防入站漏传 `eventId`/`occurredAt` 击穿幂等，`Builder` 负责默认值自动补齐；支持四段式 `eventType` 正则、`SlugCodes` `source`、`schemaVersion` `[1, 32767]`、防注入有界不可变 `headers`、`withAddedHeaders` 浅拷贝、脱敏 `toString()` 隐去 `payload`/头值，零 Jackson 依赖且严格 12 字段无污染）。
- **`CommonErrorCodes` / `ApiResponse` / `PageQuery` / `PageResult` / `SeedApiException`**（`cn.seedfire.kit.core.api.*`）：纯 JDK 零依赖统一响应信封、分页参数防爆（`MAX_SIZE = 200`）与分页载荷、最小通用错误码（含 `SERVICE_UNAVAILABLE`）及 HTTP 语义业务异常基类（含 `payloadTooLarge`、`serviceUnavailable` 与自定义码 `unauthorized`）。
- **`AuthPrincipal` / `AuthSources` / `SeedPrincipalType` / `SeedActor` / `SeedDataScope` / `SeedContextClaims` / `Ed25519ContextJwtCodec` / `SafeRedirectValidator`**（`cn.seedfire.kit.core.auth.*`）：星火生态统一身份模型与中立数据范围、纯 JDK 17+ Ed25519 `X-Seed-Context` 上下文 JWT 编解码与 JWK 公钥解析（先验签再解析载荷、拒绝 `alg=none`/`crit`/重复键/超长令牌）以及防开放重定向校验器（`v0.5.3`）。
- **`Money`**（`cn.seedfire.kit.core.money.Money`）：面向支付与财务的不可变金额值对象（`long minorUnits` + ISO-4217 2 位小数），严禁 `double`、异币种比较抛异常、确定性 `BigInteger` 最大余数分摊 `allocate` / `allocateEqually`（完整支持负金额退款/冲销）。
- **`StateTransitions`**（`cn.seedfire.kit.core.state.StateTransitions`）：不可变枚举状态机合法迁移校验器，支持终态误配检查与自定义业务异常工厂。
- **`PasswordHasher` / `SecretGenerator` / `SeedSignatureHeaders` / `SignatureValidator`**（`cn.seedfire.kit.core.crypto.*`）：PBKDF2-HMAC-SHA256 口令哈希（含长度防 DoS 与 `needsRehash`）、`SecureRandom` 高熵凭据与去易混字符可读短口令、下沉至内核供 Servlet/WebFlux/原生进程共享的 AK/SK 协议头与整秒时间窗/Nonce 校验器。
- **`DataMasker`**（`cn.seedfire.kit.core.security.DataMasker`）：面向前端与只读演示态的字段级展示脱敏（手机含 `+86`、邮箱、AK 短后缀防暴露、IPv4/IPv6、身份证、银行卡、Unicode 码点安全姓名）。
- **`SafePlaceholderRenderer` / `SqlPatterns` / `SlugCodes`**（`cn.seedfire.kit.core.text.*`）：白名单单趟切片安全占位符渲染器（防 SSTI/XSS 与嵌套二次展开）、SQL `LIKE/ILIKE` 通配符安全转义与全生态标准短码校验归一化。

- **`Ulid`**（`cn.seedfire.kit.core.id.Ulid`）：26 位 Crockford Base32 编码的 ULID 生成、校验、时间戳解析及 `toUuid` / `fromUuid` 128-bit 原生 `UUID` 无损互转（适配 PostgreSQL 18 `UUID` 主键列）。
- **`BeijingTimes` / `BeijingTimeFormat` / `InstantRange`**（`cn.seedfire.kit.core.time.*`，`v0.5.1`）：基于 `Asia/Shanghai` 与 `ResolverStyle.STRICT` 严格日历校验的 `Instant` ↔ 北京时间字符串/本地时间 ↔ 显式 `EpochMillis`/`EpochSeconds` 互转工具，以及专用于 `TIMESTAMPTZ` 范围查询的左闭右开 `[startInclusive, endExclusive)` 区间 `record`。
- **`TextNormalizers`**（`cn.seedfire.kit.core.text.TextNormalizers`，`v0.5.1`）：基于 Unicode `Cc`/`Cf` 的两档不可见与控制字符清洗（`removeInvisible` 保留 `\t`/`\n`/`\r` 适合多行文本，`removeAllControlChars` 清除全部控制符适合单行字段，无命中零分配）。
- **`Streams`**（`cn.seedfire.kit.core.stream.Streams`，`v0.5.1`）：`ofNullable` 安全建流、`distinctBy` 保序去重（支持 `null` 键与 `null` 元素）及多属性组合键有状态去重谓词 `distinctByKeys`。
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
# 离线全模块构建与单测验收（不依赖外部 Redis）
mvn clean verify

# 附带真实 Redis 8 Lua 端到端集成测试（CI 已自动挂载 redis:8-alpine）
SEED_TEST_REDIS_HOST=127.0.0.1 SEED_TEST_REDIS_PORT=6379 \
  mvn -pl seed-spring-boot-starter-redis test -Dtest=SeedRedisLuaIntegrationTest
```
