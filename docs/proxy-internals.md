# 代理行为与缓存设计

README「工作原理」一节的展开版：请求如何转发、IP 隐藏到什么程度、直连与反代怎么混用、控制面与数据面如何分工、各类资源各自的缓存策略、播放链路的空闲超时，以及安全机制里的认证头兼容与真实 IP 透传细节。

日常使用只需要知道：源站 IP 被 Cloudflare 挡住，大视频流尽量不经过 Worker 内存，鉴权头在必要时会被改写成上游能接受的形式。下面是可以逐条对照实现的部分。

## 工作原理

客户端请求先到 Worker，Worker 根据 URL 中的节点名读取 KV 中的节点配置，再构造回源请求发送到 Emby 源站；源站响应由 Worker 流式回传给客户端。对普通 API、静态资源、视频流、重定向、WebSocket，会分别走不同的处理分支。

### IP 隐藏原理

Worker 作为公网入口，外部只能看到 Cloudflare 边缘节点，而不是你的 Emby 源站真实 IP。需要注意的是，这种“隐藏”是网络入口层面的隐藏，不等于完全匿名：Cloudflare 仍会追加自身请求头，源站 TCP 层看到的也仍然是 Cloudflare 网络。

默认情况下，项目在回源时会先清洗 `X-Real-IP` / `X-Forwarded-For` / `Forwarded` 以及 `Connection` / `Upgrade` 等易伪造或可能影响协议升级的请求头，再由 Worker 注入真实内容，方便上游日志审计与访问控制。

这里的“真实 IP”指的是客户端与 Cloudflare 建立连接时被 Cloudflare 识别到的来源 IP。它可以是用户本机的公网出口 IP，也可以是用户前置代理的出口 IP。默认情况下，节点会透传 `X-Real-IP` 和 `X-Forwarded-For`；项目注入的这两个请求头传达的是同一个真实 IP，其中 `X-Forwarded-For` 不是完整代理链。并且注入发生在节点自定义请求头之后，因此节点里新增同名请求头也不能覆盖这两个值。如果个别上游会按真实出口 IP、地区或 ASN 做风控，也可以在节点级改为仅保留 `X-Real-IP`、强制不透传【慎用】。

### 直连 / 反代混合原理

本项目不是“全量一刀切反代”。它支持：

- 节点默认走 Worker 中继
- 同源 30x 跳转继续代理
- 某些节点被显式标记为“源站直连节点”后，源站 2xx 可直接下发给客户端
- 命中网盘关键词或外链策略时，可直接把目标地址返回给客户端

这意味着它既能保留 Worker 统一入口，也能在带宽敏感场景下降低 Worker 中继成本。

### 控制面 / 数据面分离原理

这次架构调整的核心，是让 Worker 只做自己擅长的轻逻辑：

- **控制面（Worker）**：鉴权、路由、UI 渲染、元数据处理、轻量级预热、轻量缓存键清洗
- **数据面（Cloudflare 原生网关）**：视频主字节流、Range 断点续传、边缘缓存、Cache Rules 脱敏共享

对应到实现上，项目已经移除了 Worker 里对视频流的“黑洞式 drain”和大对象缓存倾向。海报、字幕、白名单 `.mpd` 播放列表继续在 Worker 层用 `caches.default` 做轻缓存；**`.m3u8` 播放列表一律不写入 Worker 缓存、不参与预热**；而视频本体则尽量保持薄透传，更依赖 Cloudflare 底层转发与 Cache Rules 配置，尤其建议为视频路径启用 **Ignore query string** 来实现跨用户共享缓存。

## 缓存与性能设计

### 1. 控制面与数据面分层

- **Worker 控制面**：只处理鉴权、路由、配置读取、UI、日志编排和轻量级元数据预热
- **Cloudflare 数据面**：承接视频主字节流、Range 请求、边缘缓存和底层硬件转发
- **内存缓存**：仅保留 `NodeCache / ConfigCache / NodesIndexCache / LogDedupe` 这类轻量元数据，不在 Worker 内缓存兆级视频对象

### 2. 资源分类缓存策略

- **图片 / 静态资源 / 字幕 / 白名单 `.mpd` 播放列表**：允许缓存或轻预热；**`.m3u8` 一律不入 Worker 缓存、不预热**
- **`.mp4` / `.mkv` / `.ts` / `.m4s` 等视频主流与 HLS/DASH 分片**：不在 Worker 内做黑洞预取，不调用 `caches.default.put()` 存大对象或分片（含 `.ts` / `.m4s` 及 `/hls*`、`/dash` 下的 `.mp4` / `.fmp4` / `.cmfv` / `.cmfa` / `.aac` / `.ac3` / `.ec3`）
- **视频主流与分片响应头**：Worker 对主字节流、`206`、播放列表、HLS/DASH 分片和 smart-strm 响应一律下发 `Cache-Control: no-store`（`206` 的部分内容本就不能被共享缓存按偏移复用），不随源站 `max-age` 缓存；若在 Dashboard 的 Cache Rules 中选了“忽略源站并使用此 TTL”，请按需排除 HLS 分片路径，以免边缘规则覆盖 `no-store`
- **音频字节流与视频同判定**：`/Audio/{id}/stream|universal|original|download|file` 和 mp3 / flac / aac 等扩展名按主字节流处理（直通、无 API 重试、`no-store`），不再落进 `isApiRequest`；`/Audio/{id}/Lyrics` 这类元数据仍走 API 分支
- **回源逐跳头不下发**：请求与响应两侧均会动态解析 `Connection` 并剔除其中点名的逐跳字段；请求侧额外剔除 `proxy-authorization` / `proxy-connection` / `keep-alive` / `expect` 等头，响应侧同时剔除 `connection` / `keep-alive` / `proxy-authenticate` / `proxy-connection` / `te` / `trailer` / `transfer-encoding`、非 `101` 的 `upgrade`、`alt-svc`（防源站直连 H3 绕过 Worker），以及 `Server`、`X-Powered-By`；`101` 握手响应保留 `Upgrade` 并将 `Connection` 归一化为 `Upgrade`
- **Worker Cache Key**：URL 上会剥离 Token、设备号、客户端版本、播放会话等参数，再通过 `__identity` 哈希分区隔离身份；其中图片按 token 归一化（同用户跨设备可共享），白名单 `.mpd` 播放列表保留完整身份与会话参数分区，避免串用 `PlaySessionId` / `DeviceId`（`.m3u8` 不入 Worker 缓存）
- **Cloudflare `cf` 提示**：回源 `fetch` 不附加任何 `cf` 字段（没有 `cacheEverything` / `cacheTtl`），不覆盖 Dashboard 里的 Cache Rules
- **编码响应不入元数据缓存**：白名单可缓存 `.mpd` 播放列表（含预热）与图片均固定回源 `Accept-Encoding: identity`，避免上游压缩后被跳过；`.m3u8` 在 `GET` 回源下同样固定 `Accept-Encoding: identity`（跨域 `403` 回退重试时保留客户端原始值），避免上游返回 `gzip`/`br` 后跳过播放列表 URI 改写，但仍不入缓存、不预热；转码或非白名单 `.mpd` 播放列表不入缓存，仍保留客户端 `Accept-Encoding`；若源站仍返回非 `identity` 的 `Content-Encoding`（gzip / br 等）或 `Vary: Accept-Encoding`，响应仍不会写 `caches.default`，因为缓存命中路径不会跟客户端重新协商 `Accept-Encoding`
- **起播探测请求**：无鉴权大流 Range 请求的 HEAD 探测（不携带 `Range` / `If-Range`）结果按 isolate 缓存最长 30 秒、上限 256 条（键含节点、线路、目标 URL），仅缓存 `3xx` 跳转与明确的 `200`/`204`/`206` 非跳转结论（不负缓存 `4xx`/`5xx`），并遵守源站 `Cache-Control` 的 `no-store` / `no-cache` / `private` / `max-age`；并发冷探测不跨请求共享 Promise，避免 Cloudflare Workers 跨请求 I/O 错误
- **受管流式响应**：播放列表连续 12 秒（含 `_HLS_msn` / `_HLS_part` 的 LL-HLS 阻塞刷新为 30 秒）、媒体分片连续 15 秒没等到上游新数据时会中止上游流并记录 `stream_idle_timeout`。包装流不自动预读，只在下游请求读取时启动上游读取与计时，读到一块后立即清除计时器；下游没有下一次读取需求时不计时。客户端取消会终结输出流并释放读取器和计时器。明确的整流/下载路由（如 `/Videos/{id}/stream.ts`、`/Items/{id}/Download`，或带 `Static=true` / `Download=true`）按主字节流透传，不因 `.ts` 后缀套用分片超时；明确的 HLS / DASH、`stream/...` 或 `universal/...` 分片路径（含 `/hls*` 与 `/dash` 下的 `.mp4` / `.fmp4` / `.cmfv` / `.cmfa` / `.aac` / `.ac3` / `.ec3`）优先，即使带上述参数仍按分片处理。完整媒体端点按路径结尾匹配，不将其子目录整体视为整流；其余 `.ts` / `.m4s` 路径仍按分片处理

### 3. 轻量级元数据预热

- 预热目标：海报、白名单 `.mpd`、字幕等“导火索”资源（不含 `.m3u8`）
- 预热方式：通过 `ctx.waitUntil` 异步拉取并写入 `caches.default`
- 熔断策略：后台预热默认 `3 秒` 内拿不到响应就主动 `abort`，避免慢源站拖垮 Worker 后台连接池
- 并发策略：相同缓存键会加入已有 single-flight，整个 isolate 同时最多保留 4 个不同预热任务
- 字节预算：默认累计读取 4 MiB、可配置上限 8 MiB；响应声明大小或实际流式读取超过剩余预算时会主动取消
- 禁区：一旦识别为视频主字节流后缀，立即停止预热，不额外消耗 Worker 内存与 CPU
- `.m3u8` 与转码保护：所有 `.m3u8`（含点播与转码）一律不写入 Worker 缓存、不参与预热；包含 `Transcoding` 参数的 `.mpd`、或不在白名单路径内的 `.mpd`，同样不会写入 Worker 缓存

### 4. 上传与重试策略

- 非 `GET/HEAD` 请求不会一律做内存缓冲重试。
- 只有当 `Content-Length` 明确存在且不超过 `256 KiB` 时，Worker 才会把请求体缓冲到内存里，便于安全重试。
- 大于该阈值、长度未知或缓冲失败时，会直接保留流式转发，避免大文件上传把 Worker 内存顶爆。

### 5. 直连与省流

通过节点级“主视频流策略”（`mainVideoStreamMode`，直连 / 代理 / 跟随全局）与“源站直连节点”名单，可以让不适合 Worker 中继的数据直接回到客户端，避免无意义的带宽绕行。跨域 30x 重定向则由鉴权能否随跳转携带自动决定是否继续代理。

## 安全机制

### 登录防暴力破解

绑定 D1 后，后台登录失败次数会写入 `auth_failures` 并按访问者 IP 计数；连续失败 5 次后锁定 **15 分钟**。未绑定 D1 时登录仍可使用，但失败次数不会持久化，因此不会形成跨请求锁定。

### 管理后台加固

- 支持通过环境变量 `ADMIN_PATH` 自定义后台入口，默认仍是 `/admin`
- 冷启动时会对 `JWT_SECRET` / `ADMIN_PASS` 做一次初始化健康检查
- 登录 Cookie 的作用域会收敛到管理路径前缀，而不是整个站点根路径

### 敏感操作二次确认

- DNS 修改 API 需要显式携带 `X-Admin-Confirm: saveDnsRecords`；兼容单条更新时仍可使用 `X-Admin-Confirm: updateDnsRecord`
- 同样需要 `X-Admin-Confirm` 的还有：`purgeCache`（清理 Cloudflare 缓存）、`exportConfig` / `exportSettings`（含密钥导出）、`clearLogs`（清理日志），以及 `initLogsDb` 的高风险修复分支（确认头值是 `repairD1Schema`；它不是一个独立的 action，`confirmHighRisk` 只在带这个头时才为 `true`）
- 管理面板已自动补这个请求头；如果你自己写脚本调用管理 API，也要一并带上

### 访问控制

支持以下控制方式：

- CORS 限制（地区/IP 防护与限速交由 Cloudflare 边缘 WAF / Rate Limiting 处理）

### 认证兼容修复

项目对 Emby / Jellyfin 媒体服务认证头做了兼容处理：

- 识别 `Authorization: Emby ...` 与 `Authorization: MediaBrowser ...`
- 兼容 `X-Emby-Authorization`（Emby 与 Jellyfin ≤11 读取；Jellyfin 12 默认不再读取）；`X-MediaBrowser-Authorization` 上游不读取，非 `passthrough` 模式下会被删除
- 节点级支持 `auto / emby / jellyfin / passthrough` 显式模式，便于兼容特殊上游
- 在特定 403 / 协议异常场景下做一次安全回退重试（仅媒体 GET 类请求）

节点编辑面板中的“媒体认证头模式”建议按下面理解：

- `auto`（默认推荐）：识别请求里已有的认证头家族；没有可识别 scheme 时，依次从 `X-Emby-Token` / `X-MediaBrowser-Token` / `Bearer` / 查询参数 `api_key`（或 `ApiKey`）提取 token，合成 `Authorization: MediaBrowser Token=...`（Emby 与 Jellyfin 都接受该 scheme）；其中 `X-Emby-Token` / `X-MediaBrowser-Token` 原载体保留，**`Authorization: Bearer ...` 会被改写为 `MediaBrowser Token=...`**（Emby 与 Jellyfin 原生均不接受 `Bearer`；若自建网关依赖 `Bearer` 请使用 `passthrough` 模式），而 `Authorization: Basic ...` 等非媒体/非 `Bearer` scheme 会原样保留不覆盖；已识别的 `Emby` scheme 会统一改写成 `MediaBrowser`，因为 Jellyfin 12 只接受后者，显式 `emby` 模式才保留 `Emby`
- `emby`：强制改写为 `Emby` 家族，直连重定向查询参数用 `api_key`
- `jellyfin`：强制改写为 `MediaBrowser` 家族，对合成/合并进 `Token="..."` 的值做 URI 编码（对齐 Jellyfin `AuthorizationContext` 的 `WebUtility.UrlDecode`），删除 `X-Emby-Authorization` 与 `X-MediaBrowser-Authorization`（保留原 `X-Emby-Token` / `X-MediaBrowser-Token`，Jellyfin 12 关闭 legacy 时会自动忽略），直连重定向查询参数用 `ApiKey`
- `passthrough`：完全透传（保留原始认证头），不改写 `Authorization` / `X-Emby-Authorization` / `X-MediaBrowser-Authorization`，适合你已确认上游需要保留原始头部的场景

> **Jellyfin 12 注意**：`EnableLegacyAuthorization` 默认关闭后，`X-Emby-Token`、`X-MediaBrowser-Token`、`X-Emby-Authorization`、`Emby` scheme 和 `api_key` 查询参数都会被上游忽略，只剩 `Authorization: MediaBrowser Token=...` 与 `ApiKey` 查询参数。`auto` 模式已自动补 `MediaBrowser` scheme；若客户端只把 token 放在 `api_key` / `ApiKey` 查询里、没有任何认证头，非 `passthrough` 模式的 Worker 会从查询参数提取 token 并补出 `Authorization` 头；若客户端发送的 `Authorization` / `X-Emby-Authorization` 只带设备信息、token 放在 `X-Emby-Token` 等头里，Worker 也会把 token 合并进 `Authorization`，这两种迁移场景都无需额外配置；`passthrough` 模式完全透传、不做改写。
>
> **直连回退与跳转鉴权兼容**：跳转允许暴露 APIKEY / token 与授权头。只要请求中可提取到 token（`Authorization` / `X-Emby-Authorization` 的 `Token=`、`X-Emby-Token` / `X-MediaBrowser-Token`、`Bearer` 或原始 URL 的 `api_key` / `ApiKey`，含 `passthrough` 模式）且 `Authorization` 不是 `Basic`/自定义 scheme，同源（含相对路径重写与 Worker 同源 URL）和跨域 `3xx` 均会自动补全查询鉴权（`auto` 同时补 `api_key` 与 `ApiKey`，`emby` 只补 `api_key`，`jellyfin` 只补 `ApiKey`），不再因同时携带私密 Cookie/头而返回 `409`；无 token、携带 `Basic`/自定义 `Authorization` scheme 或仅依赖私密 Cookie/非 Token 头的请求，在入口/跳转 `DIRECT` 分支会自动回退 Worker 代理跟跳（跳数用尽或流式上传体则透传 `3xx`）。Worker 跟随上游触发的跨域跳转或 `__playback-relay` 快速外链中继时均透传客户端授权头与 Cookie（`__playback-relay` 仍隔离节点管理员 `node.headers` 中配置的鉴权头与 Cookie）；遇到 S3 / R2 / OSS / GCS / COS / OBS / TOS / Azure SAS（含 `sv`+`sig`）等明确云存储预签名 URL 时，不改写查询参数且首跳立即剥离 `Authorization` / `X-Emby-Authorization` / `X-Emby-Token`、`Cookie` 与私有鉴权头（含精确头名 `CF-Access-Jwt-Assertion` / `X-JWT` / `X-HMAC` / `X-Sign` / `X-Auth-Sign`）；遇到通用限时签名 URL（`expires` / `expire` / `exp` / `deadline` 搭配 `token` / `sign` / `sig` / `signature` / `auth_key` / `md5` / `st`，以及 `auth_key`、`_upt`、`wssecret` + `wstime`）时，同样不改写查询参数，但首跳保留授权头以兼容前后端分离 Emby / Jellyfin，若严格签名存储返回 `403` 再由 `protocolFallback` 剥离授权头重试。
>
> **节点地址**：Jellyfin 12 移除了 `/emby` 与 `/mediabrowser` 路由前缀，节点 `target` 建议直接填站点根（如 `https://jellyfin.example`）。Worker 的节点探测和上游 `Location` 映射会容忍多出来的 `/emby` 根，普通代理请求、PlaybackInfo 改写与元数据预热仍严格按配置的 `target` 基路径回源。

### 播放中继（`__playback-relay`）

`__playback-relay` 用于快速添加外部线路而无需额外节点配置；`PlaybackInfo` 里的绝对外域媒体地址也会改写为 `/__playback-relay/...?__pb_target=<base64url>`。中继只接受 `http:` / `https:`，转发 `Range` / `If-Range` 以及客户端自带的鉴权头与 `Cookie`（支持直连 `3xx` 或 Worker 代理跟随，遇到明确云存储预签名 URL 首跳仍剥离全部鉴权头与 `Cookie`，遇到 `403` 仍由 `protocolFallback` 剥离重试）；为防止节点管理员私钥外泄，**节点 `node.headers` 中配置的管理员鉴权头与 `Cookie` 仍会被隔离**，且请求不写 metadata / PlaybackInfo 缓存、不参与多 target failover。

清单（`.m3u8` / `.mpd`）的 relay 路径会额外编码目标 origin，清单内的相对分片、密钥和初始化片段可以继续走中继；对于 `#EXTM3U` 响应（含无 `.m3u8` 后缀但 `Content-Type` 为 MPEGURL 的清单，上限 2 MiB），Worker 还会重写节点代理下的根相对与同源绝对 URI（以及 `URI="..."` 属性），并在 `__playback-relay` 下将绝对 URI、根相对 URI、逃逸出 `/~<origin>` 的相对路径与无后缀清单内的相对 URI 一并改写回中继路径。`.m3u8` 不写入 `caches.default`，每次请求按入口与线路变体动态改写。清单 URL 查询参数中的鉴权不会自动继承到相对分片，分片需要自带鉴权，或由 CDN 通过 Cookie 等机制授权。

### 上游真实 IP 透传控制

- 节点级支持 `realClientIpMode = inherit / forward / strip / disable`（缺失或未识别值按 `inherit` 跟随全局 `defaultRealClientIpMode`，全局默认为 `forward`），其中 `forward` 在界面中显示为“透传 `X-Real-IP` 和 `X-Forwarded-For`”，`strip` 在界面中显示为“仅保留 `X-Real-IP`”，`disable` 在界面中显示为“强制不透传【慎用】”
- 项目会先清洗 `X-Real-IP` / `X-Forwarded-For` / `Forwarded` 以及 `Connection` / `Upgrade` 等请求头，再按配置注入真实内容，避免伪造并减少协议升级异常
- 这里的“真实 IP”指 Cloudflare 识别到的连接来源 IP，可以是用户直连出口，也可以是用户代理出口
- 真实客户端 IP 透传由 `X-Real-IP` 和 `X-Forwarded-For` 决定；全局默认 `forward` 时节点会透传这两个请求头，其中 `X-Forwarded-For` 不是完整代理链，而是单个真实 IP
- 注入发生在节点自定义请求头之后，因此节点里新增同名请求头也不能覆盖 `X-Real-IP` / `X-Forwarded-For`
- `strip` 会先清理 `CF-Connecting-IP` / `CF-IPCountry` / `CF-IPCity` / `True-Client-IP` / `Via` 等边缘与代理来源头，再仅注入 `X-Real-IP`，不补写 `X-Forwarded-For`；用于处理个别上游按 `X-Forwarded-For` 或 Cloudflare 来源头风控导致 `403/503` 的场景
- `disable` 会强制不透传 `X-Real-IP` 和 `X-Forwarded-For`，并同步剥离上述 `CF-*`、地理定位头及常见代理来源头；适用于上游限制特定地区/入口 IP、或不允许携带转发头的场景，需谨慎使用

节点编辑面板中的“真实客户端 IP 透传”建议按下面理解：

- `inherit`（界面显示为“继承全局 (默认)”）：跟随设置页的 `defaultRealClientIpMode`（默认 `forward`）
- `forward`（界面显示为“透传 `X-Real-IP` 和 `X-Forwarded-For`”）：对当前节点透传 `X-Real-IP` 和 `X-Forwarded-For`
- `strip`（界面显示为“仅保留 `X-Real-IP`”）：对当前节点清理边缘/代理来源头并仅保留 `X-Real-IP`，不补写 `X-Forwarded-For`
- `disable`（界面显示为“强制不透传【慎用】”）：对当前节点强制不透传 `X-Real-IP`、`X-Forwarded-For` 及 `CF-*` / 代理来源头

## 请求处理流程图

```mermaid
flowchart TD
  Start("用户请求到达 Worker") --> Ctx["构建 route context：host / path / ADMIN_PATH / 初始化健康"]
  Ctx --> HP{"enableHostPrefixProxy 且 host 是配置 host 的子域?"}
  HP -- 是 --> Proxy["NodeProxyFacade 节点代理"]
  Ctx --> Admin{"管理端路由?"}

  Admin -- "GET / 或 favicon" --> Landing["落地页 / 静态图标<br/>标题注入 APP_VERSION"]
  Admin -- "ADMIN_PATH GET" --> Shell["管理端 HTML<br/>已上传 HTML 优先，否则 ASSETS /index.html"]
  Shell --> Client["返回客户端"]
  Admin -- "ADMIN_PATH/login POST" --> Login["Auth 登录校验<br/>绑定 D1 时按 IP 计失败并锁定"]
  Admin -- "ADMIN_PATH POST" --> Auth{"JWT 校验"}
  Auth -- 失败 --> Err401["401 未授权"]
  Auth -- 通过 --> AdminAPI["按 action 分发：节点 / 设置 / 日志 / DNS / 备份"]
  Admin -- 否 --> Proxy

  Proxy --> NodeRoute{"节点解析：host-prefix / 兼容路径 / /{节点名}/{密钥?}/{路径}"}
  NodeRoute --> Exists{"节点是否存在"}
  Exists -- 否 --> Err404["404 Not Found"]
  Exists -- 是 --> Policy["访问策略：节点密钥"]
  Policy --> HeaderPatch["请求头清洗与 Emby / Jellyfin 鉴权补丁"]
  HeaderPatch --> Upstream["回源：failover / 探测 / 超时 / 重试"]
  Upstream --> Redirect{"重定向映射<br/>只跟随 301 / 302 / 303 / 307 / 308"}

  Redirect -- "同源" --> Follow["继续代理跳转"]
  Redirect -- "无 token 且依赖头/Cookie" --> Fallback["优先回退代理跟跳<br/>跳数用尽则透传 3xx"]
  Redirect -- "外部直链 / 有 token" --> Direct["补查询鉴权并下发 Location<br/>（预签名存储 URL 跳过）"]
  Redirect -- "非 http(s) / 无法解析" --> Drop["删除 Location"]
  Redirect -- "无重定向" --> Resp["处理响应头"]

  Follow --> Resp
  Fallback --> Resp
  Resp --> Cache{"分类缓存策略"}
  Cache -- "静态资源" --> StaticCache["边缘缓存"]
  Cache -- "视频流" --> PassThrough["沿用源站 / 数据面缓存头"]
  Cache -- "PlaybackInfo" --> Rewrite["PlaybackInfo 改写 / 有界缓存"]

  StaticCache --> Finish["返回客户端"]
  PassThrough --> Finish
  Rewrite --> Finish
  Direct --> Finish
  Drop --> Finish
```

> 跳转分支按兼容策略运行：允许向同源与跨域跳转暴露 APIKEY / token 与授权头（预签名存储 URL 不追加查询参数且跟跳时剥离 `Authorization`）；非 http(s) 或无法解析的 `Location` 一律删除；`__playback-relay` 透传客户端凭据，但仍隔离节点管理员 `node.headers` 中配置的鉴权头与 Cookie。详细分层见 [`architecture.md` 第 3 节](./architecture.md#3-请求生命周期)。
