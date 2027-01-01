package cn.seedfire.kit.core.api;

/**
 * 星火生态通用语义化 API 错误码常量（单一事实来源）。
 *
 * <p>仅收录跨业务与通用底座共享的基础错误码；领域专属错误码（如网关重载超时、业务状态机拒绝等）
 * 由各服务在自身模块内自行扩展定义。
 */
public final class CommonErrorCodes {

    /** 请求处理成功。 */
    public static final String OK = "OK";

    /** 参数校验失败、请求格式或类型错误。 */
    public static final String VALIDATION_ERROR = "VALIDATION_ERROR";

    /** 未认证、令牌缺失或已失效。 */
    public static final String UNAUTHORIZED = "UNAUTHORIZED";

    /** 已认证但无权执行当前操作。 */
    public static final String FORBIDDEN = "FORBIDDEN";

    /**
     * 已认证但无当前应用（{@code appCode}）的访问权限（对应 HTTP 403）。
     *
     * @since 0.5.3
     */
    public static final String APP_FORBIDDEN = "APP_FORBIDDEN";

    /** 请求的资源或接口路径不存在。 */
    public static final String NOT_FOUND = "NOT_FOUND";

    /** HTTP 请求方法不被目标端点支持。 */
    public static final String METHOD_NOT_ALLOWED = "METHOD_NOT_ALLOWED";

    /** 客户端 {@code Accept} 响应媒体类型不可协商。 */
    public static final String NOT_ACCEPTABLE = "NOT_ACCEPTABLE";

    /** 资源状态冲突、被占用或并发版本冲突。 */
    public static final String CONFLICT = "CONFLICT";

    /** 唯一键或业务编码重复。 */
    public static final String DUPLICATE_KEY = "DUPLICATE_KEY";

    /** 请求体或上传文件体积超过服务端上限。 */
    public static final String PAYLOAD_TOO_LARGE = "PAYLOAD_TOO_LARGE";

    /** 请求 {@code Content-Type} 不受支持。 */
    public static final String UNSUPPORTED_MEDIA_TYPE = "UNSUPPORTED_MEDIA_TYPE";

    /** 触发限流或防爆破锁定。 */
    public static final String TOO_MANY_REQUESTS = "TOO_MANY_REQUESTS";

    /** 服务端加解密、签名或密钥环操作失败。 */
    public static final String CRYPTO_ERROR = "CRYPTO_ERROR";

    /** 依赖的下游服务、缓存或存储暂时不可用。 */
    public static final String SERVICE_UNAVAILABLE = "SERVICE_UNAVAILABLE";

    /**
     * 认证中心、权限中心或网关密钥服务暂时不可用（fail-closed，对应 HTTP 503）。
     *
     * @since 0.5.3
     */
    public static final String AUTH_UNAVAILABLE = "AUTH_UNAVAILABLE";

    /** 未预期系统内部异常。 */
    public static final String INTERNAL_ERROR = "INTERNAL_ERROR";

    private CommonErrorCodes() {
    }
}
