# Changelog

All notable changes to tlsprint are documented here. This project adheres to
[Semantic Versioning](https://semver.org/).

## [v1.0.10] - 2026-12-18

模块标签：`v1.0.10`（根模块，含 preset 数据）、`utls/v1.1.4`、`client/v1.1.4`。
子模块本次只上抬对根模块的依赖（`v1.0.9` → `v1.0.10`，`client` 另把 `utls` 抬到
`v1.1.4`）——预设数据内嵌在根模块里，不抬的话它们的使用者拿到的仍是旧的 54 个预设。

### Added

- **Preset**：新增 `TLS_CHROME_159_MACOS_10_15_7`（来自真实 Chrome 159.0.8154.112 的
  `tls.peet.ws` 抓包，两次独立抓包交叉确认；headless 仅污染 UA，已归一化回
  `Chrome/159.0.0.0`），注册表 54 → 55 个，`Lookup("chrome")` 现解析到 159。
  已由 JA3 不变量测试和 `utls` 线上字节级回环测试覆盖。

  传输层**与 158 完全一致**（自 152 起第八个版本未变）：15 个 cipher、17 个扩展的
  **集合**（两次抓包顺序不同，仍是每条连接随机排列）、`supported_groups`
  （`X25519MLKEM768` 在前）、`supported_versions`、签名算法（含 ML-DSA
  `0x0904`/`0x0905`/`0x0906`）、JA4（`t13d1517h2_8daaf6152771_cb7bf5808d99`）、
  Akamai HTTP/2 指纹（`1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p`）、
  13 个请求头的**顺序**，以及 `51764` 载荷（186 字节 / 28 条目，与 155–158
  逐字节相同）。

  **实质变化只在请求头的值**：`sec-ch-ua` 的 grease 品牌轮换为
  `"Not/A)Brand";v="8"`，品牌顺序又变回 `Google Chrome` → `Not/A)Brand` →
  `Chromium`；UA 版本号 158 → 159。`Accept` 里的 `image/jxl` 自 155 起已在，本次未再变化。

## [v1.0.9] - 2026-12-02

模块标签：`v1.0.9`（根模块，含 preset 数据与解析修复）、`utls/v1.1.3`、
`client/v1.1.3`。子模块本次只上抬对根模块的依赖（`v1.0.8` → `v1.0.9`，`client`
另把 `utls` 抬到 `v1.1.3`）——预设数据内嵌在根模块里，不抬的话它们的使用者拿到的
仍是旧的 53 个预设。

### Fixed

- **`hello`：`compress_certificate` 扩展的长度前缀读错了（真实缺陷）**。
  `DecodeCertCompression` 一直按 **2 字节**长度前缀解析，而 RFC 8879 §3.1 声明的
  算法向量是一字节前缀（`CertificateCompressionAlgorithm algorithms<2..2^8-2>`）。
  实测真实字节：Chrome 158 发 `020002`（仅 brotli），Firefox 153.8.0esr 发
  `06000100020003`（zlib/brotli/zstd）。旧代码把 `0x0200`/`0x0600` 当成列表长度，
  于是 `Parse` 对**任何带该扩展的真实 ClientHello** 都返回
  `compress_certificate: hello: malformed client hello`——也就是说库此前根本解析
  不了真实的 Chrome/Firefox ClientHello。

  这个缺陷没被更早发现，是因为两边都自洽：测试里的 ClientHello 由本库自己的编码器
  生成（同为 2 字节前缀，编码解码互相抵消），而预设来自独立脚本，不走 `hello.Parse`。

  修复：`DecodeCertCompression` 改用 1 字节前缀；新增 `EncodeCertCompression`；
  `ToClientHello` 补上 `setPayload(iana.ExtCompressCertificate, …)`（此前编码路径
  根本没写这个扩展，会产出空 body）。新增回归测试用真实浏览器的两个 body 做
  golden 向量（`hello/certcompression_test.go`）。

### Added

- **Preset**：新增 `TLS_FIREFOX_153_MACOS_10_15_7`，注册表 53 → 54 个，
  `Lookup("firefox")` 现解析到 153。

  来源不是 peet.ws，而是**本地抓包**：给随包自带的 Firefox 153.8.0esr
  （`firfox_spider` 定制构建）注入自签 CA，用本地 TLS+HTTP/2 服务器 `ffcap`
  同时抓 ClientHello 原始字节与解密后的 h2 帧流，两次独立握手逐字段一致。

  与 `TLS_FIREFOX_151_WINDOWS` 相比，传输层有两处真实差异（macOS 与 Windows 的
  密码学差异，不是版本漂移）：cipher 多了 `49162`（ECDHE-RSA-AES256-SHA，16 个
  cipher），签名算法多了 `515`（ecdsa_sha1，11 个）；扩展顺序（17 个）、
  `supported_groups`（含 X25519MLKEM768 `0x11ec`）、`supported_versions`、
  `cert_compression`、`delegated_credentials`、`record_size_limit`（16385）以及
  Akamai HTTP/2 指纹（`1:65536;2:0;4:131072;5:16384|12517377|0:0:41|m,a,s,p`）
  全部一致。该预设同时被 JA3 不变量测试与 `utls` 线上字节级回环测试覆盖。

  用 `utls` 适配器实连本地抓包服务器，与真实 Firefox 的 ClientHello 逐扩展比对：
  17 个扩展里 **15 个的 body 逐字节相同**，只有两个由客户端随机/自行生成的除外——
  `key_share`（真实 Firefox 带 MLKEM768+X25519+P-256 三份，`utls` 只发前两份）与
  ECH grease（载荷长度不同）。它们不影响 JA3/JA4/peetprint。

## [v1.0.8] - 2026-11-23

模块标签：`v1.0.8`（根模块，含 preset 数据）、`utls/v1.1.2`、`client/v1.1.2`。
子模块本次只上抬对根模块的依赖（`v1.0.7` → `v1.0.8`，`client` 另把 `utls` 抬到
`v1.1.2`）——预设数据内嵌在根模块里，不抬的话它们的使用者拿到的仍是旧的 52 个预设。

### Added

- **Preset**：新增 `TLS_CHROME_158_MACOS_10_15_7`（来自真实 Chrome 158.0.8127.36 的
  `tls.peet.ws` 抓包，两次独立抓包交叉确认），注册表 52 → 53 个，`Lookup("chrome")`
  现解析到 158。已由 JA3 不变量测试和 `utls` 线上字节级回环测试覆盖。

  传输层**连续第四版没变**——逐项与 157 比对一致：15 个 cipher、17 个扩展的**集合**
  （顺序仍为每次连线的随机排列，两次抓包顺序不同）、`supported_groups`/
  `supported_versions`/签名算法（含 ML-DSA `0x0904`/`0x0905`/`0x0906`）、JA4
  （`t13d1517h2_8daaf6152771_cb7bf5808d99`）、Akamai HTTP/2 指纹
  （`1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p`）、13 个请求头的**顺序**，
  以及 `51764` 载荷（186 字节 / 28 条目，与 155/156/157 **逐字节相同**）。

  **实质变化只在请求头的值**：`sec-ch-ua` 的 grease 品牌轮换为
  `"Not.A/Brand";v="24"`，且品牌顺序又变了（157 是 `Not-A.Brand` → `Google Chrome`
  → `Chromium`，158 变成 `Chromium` → `Not.A/Brand` → `Google Chrome`）；UA 版本号
  157 → 158。`Accept` 里的 `image/jxl` 自 155 起已在，本次未再变化。

## [v1.0.7] - 2026-11-09

模块标签：`v1.0.7`（根模块，含 preset 数据）、`utls/v1.1.1`、`client/v1.1.1`。
子模块本次只上抬对根模块的依赖（`v1.0.6` → `v1.0.7`，`client` 另把 `utls` 抬到
`v1.1.1`）——预设数据内嵌在根模块里，不抬的话它们的使用者拿到的仍是旧的 51 个预设。

### Added

- **Preset**：新增 `TLS_CHROME_157_MACOS_10_15_7`（来自真实 Chrome 157.0.8103.39 的
  `tls.peet.ws` 抓包，两次独立抓包交叉确认），注册表 51 → 52 个，`Lookup("chrome")`
  现解析到 157。已由 JA3 不变量测试和 `utls` 线上字节级回环测试覆盖。

  传输层**连续第三版没变**——逐项与 156 比对一致：15 个 cipher、17 个扩展的**集合**
  （顺序仍为每次连线的随机排列，两次抓包顺序不同）、`supported_groups`/
  `supported_versions`/签名算法（含 ML-DSA `0x0904`/`0x0905`/`0x0906`）、JA4
  （`t13d1517h2_8daaf6152771_cb7bf5808d99`）、Akamai HTTP/2 指纹
  （`1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p`）、13 个请求头的**顺序**，
  以及 `51764` 载荷（186 字节 / 28 条目，与 155/156 **逐字节相同**）。

  **实质变化只在请求头的值**：`sec-ch-ua` 的 grease 品牌轮换为
  `"Not-A.Brand";v="99"`（157 的品牌顺序又变了：`Not-A.Brand` → `Google Chrome` →
  `Chromium`），UA 版本号 156 → 157。`Accept` 里的 `image/jxl` 自 155 起已在，
  本次未再变化。

## [utls/v1.1.0 + client/v1.1.0] - 2026-11-06

发版时的模块标签：`utls/v1.1.0`、`client/v1.1.0`（根模块的预设数据没变，不需要发版；
`client` 需要把对 `utls` 的依赖抬到 `v1.1.0`，因为它用到了新的 `PermuteExtensions`）。

### Added

- **`utls.Options.PermuteExtensions`**：ClientHello 扩展顺序随机化，对应 curl_cffi 的
  `permute_extensions`，也是 Chrome 的真实行为——它**每条连接都重排扩展顺序**，所以
  同一个 Chrome 的 JA3 每次握手都不同。

  默认关闭：预设记录的是一条抓包时的确定顺序，保持原样才能守住「线上 JA3 == preset
  的 JA3」这条不变量。打开后**有意放弃**这条等式——JA3 变成排列族里的随机成员，
  而 JA4 保持完全一致（它按扩展集合排序，集合没变）。线序约束始终满足：GREASE 位置
  不动、`padding` 仍在末尾、`pre_shared_key` 仍在最后。

- **`client`**：`SetPermuteExtensions(bool)` 与 `WithPermuteExtensions()`，按连接生效
  （连接池里已有连接不受影响）。

### Fixed

- **`client.SetBaseURL` 完全无效**：`Request.baseURL` 字段存在，但 `newRequest` 从未从
  Client 快照过去，于是所有相对 URL 都以空前缀解析、报
  `unsupported protocol scheme ""`。现在在 `R()` 持锁时快照，并发 `SetBaseURL` 仍是安全的。
  原有的 `TestClientConcurrentSetBaseURL` 只跑竞态、不断言效果，所以一直没发现。
- **多个 `Cookie()` 会互相顶掉**：每次 `SetCookie` 都独立 `Add` 一个 `Cookie` 头，
  而服务端/代理通常只读第一个，后面的 cookie 实际丢失。现在累加进同一个头
  （`a=1; b=2`）。

### Testing

- **`client` 覆盖率 57.7% → 89.5%**，新增约 900 行测试，补齐了此前 0% 的公开 API
  （包级与 Client 级动词、全部 `ReqOption`/`Request` 构造器、`Result`/`Context`/
  `Timeout`、路径参数、表单与 multipart、四种 Content-Encoding 及多段链式解码、
  TLS 校验三态、`Response` 全部访问器、错误分支）。
- **`utls`** 新增 `permute_test.go`：约束性质测试（200 轮）、扩展集合不变、
  `JA4` 不变而 `JA3` 必变，以及**真实握手的字节级验证**（6 条连接的 JA3 互不相同、
  JA4 完全一致）。

## [v1.0.6] - 2026-10-26

模块标签：`v1.0.6`（根模块，含 preset 数据）、`utls/v1.0.3`、`client/v1.0.6`。
`utls` 与 `client` 本次只上抬了对根模块的依赖（`v1.0.5` → `v1.0.6`）——预设数据内嵌在
根模块里，不这样抬，它们的使用者拿到的仍是旧的 50 个预设。

### Added

- **Preset**：新增 `TLS_CHROME_156_MACOS_10_15_7`（来自真实 Chrome 156.0.8078.48 的
  `tls.peet.ws` 抓包），注册表 50 → 51 个，`Lookup("chrome")` 现解析到 156。已由 JA3
  不变量测试和 `utls` 线上字节级回环测试覆盖。

  传输层**完全没变**——逐项与 155 比对一致：15 个 cipher、17 个扩展的**集合**
  （顺序仍为每次连线的随机排列，两次抓包顺序不同）、`supported_groups`/
  `supported_versions`/签名算法（含 ML-DSA `0x0904`/`0x0905`/`0x0906`）、JA4
  （`t13d1517h2_8daaf6152771_cb7bf5808d99`）、Akamai HTTP/2 指纹
  （`1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p`）、13 个请求头的**顺序**，
  以及 `51764` 载荷（186 字节 / 28 条目，与 155 **逐字节相同**）。

  **实质变化只在请求头的值**：`sec-ch-ua` 的 grease 品牌轮换为
  `"Not:A-Brand";v="8"`（156 的品牌顺序也变成 `Not:A-Brand` → `Chromium` →
  `Google Chrome`，与 155 的 `Google Chrome` 打头不同），UA 版本号 155 → 156。
  `Accept` 里的 `image/jxl` 自 155 起已在，本次未再变化。

### Fixed

- **文档**：修正 README（中文，pkg.go.dev 渲染的那一份）里几处已过期或具误导性的内容：
  - 「发布说明」原称四个模块路径"均为占位符"、要求读者替换成自己的命名空间、并给出
    `utls/v0.1.0` 这类标签——而模块早已发布到 `v1.0.5`。现改为列出当前真实标签，并
    补充两条发布要点（预设内嵌于根模块故须同步抬子模块依赖；`git push` 不会推标签）。
  - 亮点与对比表里的预设数量改为当前真实值（`51`）。
  - 「仓库结构」原称"三个 Go module"且表里漏了 `http2`，改为四个并补上该行。
  - 安装段不再表述"发布到自己的命名空间"。

  pkg.go.dev 渲染的是**已打标签版本**里的 README，所以这些修正要随本标签
  （`v1.0.6`）之后才会反映到 pkg.go.dev 上。

## [v1.0.5] - 2026-10-09

模块标签：`v1.0.5`（根模块，含 preset 数据）、`utls/v1.0.2`、`client/v1.0.5`。
`utls` 与 `client` 本次只上抬了对根模块的依赖（`v1.0.4` → `v1.0.5`）——预设数据内嵌在
根模块里，不这样抬，它们的使用者拿到的仍是旧的 49 个预设。

### Added

- **Preset**：新增 `TLS_CHROME_155_MACOS_10_15_7`（来自真实 headful `tls.peet.ws` 抓包），
  注册表 49 → 50 个，`Lookup("chrome")` 现解析到 155。已由 JA3 不变量测试和 `utls`
  线上字节级回环测试覆盖。

  又一次确认传输层没变：cipher 列表、17 个扩展集合、`supported_groups`/
  `supported_versions`/签名算法、JA4（`t13d1517h2_8daaf6152771_cb7bf5808d99`）与
  Akamai HTTP/2 指纹全部与 152/153/154 一致；`51764` 载荷仍是同样的 186 字节 / 28 条目
  （仅顺序不同）。

  **这次的实质变化在请求头**：Chrome 155 的 `Accept` 增加了一个 `image/jxl`
  （JPEG XL），插在 `image/avif` 之前——这是 152→155 这一系列里第一次出现版本号以外的
  真实变化：

  ```
  152/153/154: …q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,…
  155        : …q=0.9,image/jxl,image/avif,image/webp,image/apng,*/*;q=0.8,…
  ```

  另外 `sec-ch-ua` 的 grease 品牌名又轮换了一次：
  `"Google Chrome";v="155", "Chromium";v="155", "Not(A:Brand";v="24"`。

## [v1.0.4] - 2026-09-28

模块标签：`v1.0.4`（根模块，含 preset 数据）、`utls/v1.0.1`、`client/v1.0.4`。
`utls` 与 `client` 本次只上抬了对根模块的依赖（`v1.0.0` → `v1.0.4`）——预设数据内嵌在
根模块里，不这样抬，`client`/`utls` 的使用者拿到的仍是旧的 47 个预设。

### Added

- **Presets**: `TLS_CHROME_153_MACOS_10_15_7` 和 `TLS_CHROME_154_MACOS_10_15_7`，
  来自 `tls.peet.ws` 抓包（注册表现共 49 个；`Lookup("chrome")` 现在解析到 154）。
  两者都由 JA3 不变量测试覆盖，并已加入 `utls` 的线上字节级回环测试。

  Chrome 153/154 在**传输层与 152 完全相同**：同样的 15 个 cipher、同样的 17 个扩展
  集合、同样的 `supported_groups`/`supported_versions`/签名算法，JA4
  （`t13d1517h2_8daaf6152771_cb7bf5808d99`）与 Akamai HTTP/2 指纹
  （`1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p`）逐字节一致。真正随版本变化的
  只有 **Client Hints**：版本号，以及 Chrome 每个版本伪随机轮换的 grease 品牌名
  （152 = `"Not?A_Brand";v="24"`、153 = `"Not_A Brand";v="8"`、
  154 = `"Not A(Brand";v="99"`）——只能抓，无法推导。

  和所有 Chrome 预设一样，线上**扩展顺序只是一个抽样**：Chrome 每次连接都会打乱，
  所以 JA3 会变，而 JA4 / peetprint 稳定。

## [v1.0.3] - 2026-09-10

模块标签：`http2/v1.0.1`、`client/v1.0.3`（`client` 现在依赖 `http2 v1.0.1`）。

### Fixed

- **http2** (fork): the receive window enforced locally is now aligned with the
  window a `Fingerprint` advertises on the wire. A preset that advertises a
  wider stream window than the transport's 4 MiB default (Chrome 6 MiB, curl
  8.4 10 MiB, OkHttp 16 MiB — 29 of the 47 curated presets) let a fully
  compliant server overflow the client's own accounting, tearing the connection
  down with a spurious `FLOW_CONTROL_ERROR` partway through any body larger than
  ~4 MiB. The connection-level window is aligned the same way. Covered by
  `TestFingerprintAdvertisedWindowIsEnforcedLocally` (8 MiB body across five
  advertised windows).
- **client**: `SetResult` decoded the raw, still-compressed response body rather
  than the decompressed one, so it failed with `invalid character '\x1f'` on any
  gzip/br/zstd-encoded 2xx. Presets send `Accept-Encoding` themselves, which
  suppresses net/http's transparent decompression. It now decodes the same bytes
  as `Response.JSON`.
- **client**: the top-level `client.Get(..., Impersonate("firefox-145"))` form
  sent the *default* preset's headers (e.g. Chrome's User-Agent) on top of the
  requested preset's TLS fingerprint, because `Impersonate` assigned the preset
  without re-applying header defaults or rebuilding the transports. It now
  routes through `SetBrowser`, so headers and connections follow the preset.
- **client**: plain `http://` targets silently bypassed a configured proxy and
  were dialled directly. They now go through net/http's proxy support
  (absolute-form request line), while `https://` targets keep the existing
  CONNECT tunnel. A cleartext target therefore requires a plaintext proxy; an
  `https://` proxy combined with an `http://` target now reports an explicit
  error instead of quietly connecting directly.

## [v1.0.2] - 2026-09-03

### Fixed

- **client**: HTTP proxies now support **username:password** in the URL
  (`http://user:pass@host:port`). The tunnelled CONNECT request includes the
  `Proxy-Authorization` header (Basic auth). Verified with an authenticated
  CONNECT-proxy integration test.

## [v1.0.1] - 2026-09-03

### Fixed

- **client**: the response body is now decompressed automatically from the
  `Content-Encoding` header (gzip, deflate, `br`, `zstd`), so
  `Response.String()/Body()/JSON()` return readable content. `RawBody()` keeps
  the original compressed bytes. Fixes `invalid character '\x8f'` when parsing
  a brotli-encoded JSON response (e.g. TikTok) without manual decoding.

## [v1.0.0]

Initial open-source release.

### Added

- **Core model** (`tlsprint` root package): `Profile`, `TLSProfile`,
  `HTTP2Profile`, `HeaderProfile` with JSON round-tripping and validation.
- **Registries** (`tlsprint/iana`): name↔id tables for TLS extensions, cipher
  suites, named groups, signature algorithms, versions and HTTP/2 settings,
  plus RFC 8701 GREASE semantics (`IsGrease`, `GreaseMarker`, `NextGrease`).
- **Wire codec** (`tlsprint/hello`): byte-faithful ClientHello parse and
  construction (record / bare-handshake / bare-body auto-detection), strict
  decoders and encoders for well-known extensions, profile extraction.
- **Codecs**:
  - `tlsprint/ja3` — canonical JA3 strings and md5 hashes (GREASE-free per
    ecosystem convention), parse and format helpers.
  - `tlsprint/ja4` — JA4 fingerprints implemented against the FoxIO JA4
    specification, validated with the spec's canonical example vector
    (`t13d1516h2_8daaf6152771_e5627efa2ab1`).
- **Preset registry** (`tlsprint/preset`): 46 curated fingerprints embedded
  from `preset/data/registry.json`, lookup by exact/normalised name or by
  product, with a data-provenance statement and the JA3-re-derivation
  invariant enforced in tests.
- **uTLS adapter** (`tlsprint/utls`, separate Go module): profile → uTLS
  `ClientHelloSpec` conversion with documented GREASE/ALPN/key-share options,
  pinned against `github.com/refraction-networking/utls v1.8.2`.
- **TLS dial API** (`tlsprint/utls`): `Dial` / `DialByName` apply a preset
  fingerprint and complete a real TLS handshake (custom dialer, root pool and
  verification options included). Loopback integration tests capture the
  ClientHello actually sent and assert its canonical JA3 equals the preset's.
- **Chrome 152 preset** (`TLS_CHROME_152_MACOS_10_15_7`): added from a real
  `tls.peet.ws` capture — cipher order, groups (incl. X25519MLKEM768),
  versions, signature algorithms (with a leading GREASE), HTTP/2 settings and
  header defaults; verified end-to-end against `tls.peet.ws` (server-reported
  JA3 matches) and a real Akamai-protected site.
- **Unknown-extension raw payloads** (`tlsprint.TLSProfile.ExtraExtensions`):
  profiles can carry opaque bodies for extension types the semantic model does
  not decode (e.g. Chrome's 0xCA34), so engines can reproduce them exactly.
- **Handshake compatibility fixes** (`tlsprint/utls`), validated against a
  real Akamai-protected site:
  - GREASE markers inside payload lists (supported_groups, supported_versions)
    are now emitted as randomized GREASE values rather than literal
    placeholders, which strict servers reject as invalid identifiers.
  - Extensions that profiles list but carry no payload — SCT (18) and the
    ALPS codepoints (17513 / 17613) — are omitted instead of being marshaled
    as malformed zero-length bodies (a fatal `decode_error` on Akamai).
  - `psk_key_exchange_modes` defaults to `psk_dhe_ke` (Chrome's value) when a
    profile records the extension but not the modes.
  - ECH is emitted as Chrome's GREASE ECH (`BoringGREASEECH`) when no ECH
    configs are present.
  - ALPS (17513 / 17613), SCT (18) and post_handshake_auth (49) are now
    emitted with their correct wire forms (previously omitted); unknown
    extension types carry their raw `ExtraExtensions` payload when one exists,
    and are omitted otherwise rather than emitting a malformed empty body.
- **JA4**: GREASE values in the signature-algorithm list are now ignored, per
  the JA4 spec (Chrome prefaces sigalgs with a GREASE value).
- **HTTP/2 fingerprinting (option C)** — forked `tlsprint/http2` transport
  (based on `golang.org/x/net/http2`) with a configurable connection
  fingerprint: exact SETTINGS parameter order, the initial WINDOW_UPDATE, the
  request pseudo-header order (`m,a,s,p`), the request header order, and the
  stream priority on the HEADERS frame. The `client` applies these from the
  preset's HTTP/2/header profiles. Verified live against `tls.peet.ws`:
  the reported `akamai_fingerprint` and the HEADERS field order match the real
  Chrome 152 capture exactly.
- **Client header defaults**: `SetBrowser` now also applies the preset's
  declared header values (sec-ch-ua, accept, ...) as default request headers,
  refreshed on preset switch, unless the user set them explicitly.
- **curl_cffi-style API**: module-level `client.Get/Post/...` with the
  fingerprint passed on the call (`Impersonate("chrome-152")`) plus reusable
  session verbs and request options (`Header/Headers/Query/Cookie/Body/...`).
- **Automatic response decompression** (`client`): `Body`/`String`/`JSON` now
  decode the response based on `Content-Encoding` (gzip, deflate, br, zstd)
  transparently; `RawBody()` exposes the original compressed bytes.
- **Release-readiness fixes** (from an independent adversarial review):
  - Newest-preset resolution now compares versions numerically
    (`Lookup("curl")` correctly returns 8.16.0, not 8.9.1).
  - `Client` is genuinely safe for concurrent use: `baseURL` is snapshotted
    into each request; added `Close`/`CloseIdleConnections` and the module-level
    helpers recycle their connection pool.
  - `ja3.Compute`/`FromProfile` no longer panic on nil.
  - `TLSProfile.Validate` now enforces real structural invariants (duplicate
    ids, empty ciphers/extensions) and adds `ValidateStrict`.
  - HTTP/2 h1 fallback only retries idempotent requests with a replayable body.
  - The preset's HTTP/2 PRIORITY frames are forwarded to the wire.
  - `https://` proxies are dialed over TLS (and unknown schemes are rejected)
    instead of silently downgrading to plaintext.
  - Removed a duplicate SETTINGS field in the http2 fork; client package docs
    updated to reflect the implemented HTTP/2 fingerprinting.
- **CLI** (`cmd/tlsprint`): `list`, `show`, `fp` subcommands.
- **HTTP client** (`tlsprint/client`, separate Go module): resty/proteus-style
  `NewClient().SetBrowser(...)` + fluent `R()` builder with Get/Post/Put/Patch/
  Delete/Head, query/path params, headers, auth, JSON/form/multipart bodies,
  result decoding, cookies, redirects, CONNECT proxies and timeouts. TLS
  fingerprinting is applied per connection through the uTLS adapter; HTTP/2 is
  attempted first with automatic HTTP/1.1 fallback (`ForceHTTP1()`/`UseHTTP2()`
  to pin). Covered by loopback integration tests (h2, h1 fallback, forms,
  redirects, cookies).
- **Tooling** (`tools/importproteus`): reproducible converter from a reference
  preset export to the canonical registry data.
- **Docs**: English and Chinese README, data provenance, contribution and
  security guides, CI workflow.
