# 站间材料安全交换网关

用于两个协作站在同一受控主机上部署发送簿和接收网关。接收端监听回环地址，真实交换使用 TLS 1.3 双向认证。网关比对业务信任目录中的客户端证书指纹，并独立核对发送站的 Ed25519 报文签名、目标站、流水范围和正文摘要。发送端校验站点域名、CA 和接收端证书指纹。示例的站点身份和材料在临时目录生成，验收结束后销毁。

## 验证和运行

固定 Node.js 22.23.4，无第三方 npm 包。合成 X.509 证书由本地 OpenSSL 生成，报文与回执使用 Node 内置密码库。执行 `npm test`、`npm run build`、`npm run acceptance` 和 `npm run disclosure` 可验证受控的站间通信、隔离处置、按序放行与签收，以及跨区最小披露摘录的签发、离线核验和状态更新。`npm run check` 依次执行上述全部检查。

`npm start` 和 `node bin/gateway.js --help` 显示命令。接收端使用 `node bin/gateway.js serve` 后跟本地配置文件路径。配置包含 `trust`、`database`、`sealKey`、`tls`，可选 `port`，默认 7443。附件文件路径相对配置目录。服务端 TLS 的 `key`、`cert`、`ca` 分别指定服务私钥、服务证书和信任 CA 文件。授予能够读取本地配置与材料目录的服务账户所需的文件权限，并将私钥和数据库留在受控主机。

信任目录记录 `localStation`、`maxAgeSeconds`、`futureSeconds`、`stations`、`routes` 和 `receiptSeal`。每个远端站提供 `id`、`certificatePins`（叶证书 DER 的 SHA-256）及 `messageKeys`（每项填写 `id`、`publicKey`、`notBefore`、`notAfter`）。每条路由指定 `from`、`stream`、`mediaTypes` 和 `maxAhead`。回执印鉴填 `id` 和 `publicKey`。私钥由 `sealKey` 指向，且报文与回执使用不同密钥。接收库固定信任目录的首次绑定，变更语义配置后打开现有库会报冲突。单纯调整列表顺序不会改变绑定。

发送端使用 `node bin/sender.js` 下的 `stage`、`send` 和 `receipt`。三个命令均使用配置、传输流和材料编号，`stage` 再接媒体类型、处置标记和材料文件位置。发送配置使用 `identity`（`source`、`destination`、`keyId`、`streams`）、`database`、`signKey`、`receiverSeal`（回执印鉴 `id` 和公钥文件 `publicKey`）、`tls`、`port` 和 `serverPin`，可选 TLS `servername`，默认 localhost。发送簿固定站点身份，先持久签发再传输。同一传输流和材料编号可原样重试，换正文或声明需使用新编号。

## 接收规则

- `POST /v1/frames` 通过已登记的 TLS 端点提交 JSON。正文包含 `claims`、`signature`、`content`。签名和正文均为标准 Base64。签名对键名递增的 UTF-8 JSON 声明执行 Ed25519。
- 声明字段为 `version`、`from`、`to`、`stream`、`id`、`seq`、`prior`、`sentAt`、`keyId`、`mediaType`、`handling`、`payloadDigest`。版本为 1，序号从 1 开始，前一帧字段分别填写前一份规范声明的 SHA-256 或首帧的 64 个 0。时间为 UTC、含三位毫秒，正文最多 192 KiB。支持纯文本、PDF 和 PNG，`handling` 接受 routine 或 review-required。
- 接收顺序以每个来源站和传输流的持久水位为准。有缺口的合规来件在允许的距离内暂存，先验证材料及身份，随后等缺口补齐。校验要求包括签发时密钥已生效、到达时符合接收时窗、正文与签发摘要一致。
- 连续帧遇到复核标记或路由、媒体不匹配会进入隔离。被拦材料的正文不会通过通信接口返回。媒体识别核对协议声明与基本格式标记，材料内容供后续业务核对。只标记为人工复核的来件可以放行。不可放行的材料由本地经办人拒绝，拒绝也会留下正式处置和签收序号。
- 同一材料编号或序号出现互斥的有效签发时，网关保全该流和签发证据，停止进一步接收和导出。其他站点与流独立。在来源或正文验证失败之前不产生签收凭据。
- `GET /v1/receipts/{stream}/{id}` 只按通信证书对应站点查本方来件。响应区分暂存、隔离、放行、拒绝和保全。发送簿先验证印鉴和来件绑定再更新本地状态；较旧的暂存凭据不覆盖较新的正式处置。

## 本地复核与交付

以受信任的本地服务账户运行 CLI。使用 `holdings` 查询隔离声明，`review` 读取包含 `id`、`digest`、`decision`、`operator`、`reason` 的处置记录，`decision` 可为 release 或 deny。复核需匹配当前隔离条目和原签发摘要。重复提交同一处置可以取回原回执。

`export` 输出已经放行、正文及印鉴都通过检查的材料。导出返回下一页所用的签收序号。材料正文以 Base64 输出，不接收对端提供的文件名或路径。`audit` 核对回执链与原签发证据，`audit-stream` 核对每条传输流的连续处置和水位。输出包括已检查的范围和问题，发现完整性问题时退出码为 2。分页核验可在受信任的本地数据库内定位异常，另行保管真实的对外签收凭据才能比对数据库尾部是否被截断。

## 跨区审务最小披露摘录

跨区合作方通常只需要确认“某一件材料曾被本接收站正式放行、当前是否仍在供核验范围”。原回执位于全局签收链上，声明含前一条摘要、全局序号和经办/拦截细节；直接发送整条链会交出其他传输流的活动，删字段又会破坏回执签名。为此网关在原签收链之外增加独立的**最小披露摘录**协议：摘录只含外部核验方编号（受众）、被证明材料的 SHA-256 摘要、签发站与正式放行事实（时间），由独立的**披露印鉴**（Ed25519，与报文密钥、回执印鉴均不同）签名；外部核验方仅凭披露印鉴公钥即可离线验证，不访问网关数据库、配置或其他回执。原签收链、`audit` 与发送端旧回执核验路径完全不变。

披露目录是信任目录的可选 `disclosure` 段，其语义随信任目录指纹首次绑定接收库，调整授权语义后打开既有库会报 `trust_binding_changed`；仅调整列表顺序不改变绑定。配置结构：

```json
"disclosure": {
  "seal": { "id": "disclosure-seal", "publicKey": "-----BEGIN PUBLIC KEY-----..." },
  "verifiers": [
    {
      "id": "coop-north",
      "label": "北区跨区审务核验站",
      "grants": [
        { "from": "factory", "stream": "design", "materials": ["formal-release"], "profile": "origin" }
      ]
    },
    {
      "id": "coop-south",
      "label": "南区跨区审务核验站",
      "grants": [
        { "from": "mediation", "stream": "design", "materials": ["clear-head", "pending-review"], "profile": "core" }
      ]
    }
  ]
}
```

每个授权精确到 `from/stream/materials` 材料清单；`profile` 取 `core`（仅签发站、受众、时间、材料 `payloadDigest`、`released` 事实）或 `origin`（追加 `origin: { from, stream, materialId, messageDigest }` 来源定位）。配置文件顶层另用 `disclosureKey` 指向披露印鉴私钥（与 `sealKey` 回执私钥分开保管）。授权引用的路由必须已登记，披露印鉴不得与报文或回执密钥复用。

签发与登记命令（均以受信任本地服务账户运行，参数顺序见 `node bin/gateway.js --help`）：

- `gateway disclose 配置 核验方 来源站 传输流 材料编号`：返回摘录工件 `{ statement, digest, signature }`（标准输出 JSON）。签发依次通过核验方登记、受众对该材料的精确授权、材料状态必须为 `released`、放行回执印鉴与绑定校验；`held`/`buffered`/`denied`/`frozen` 材料一律返回 `disclosure_not_released`，越权返回 `disclosure_scope_denied`，未登记核验方返回 `verifier_unknown`。授权检查先于材料存在性，不向未授权方泄露材料是否存在。
- `gateway disclosures 配置`：内部审计名册，列出每份摘录的 `excerptId`、受众、事实范围、`route`、材料编号、对应的原签收 `receiptIndex/receiptDigest`、签发时间、更正链 `corrects` 与最新状态。两个合作站的摘录各自独立，审计员可据此核对每份凭据对应哪一件材料，无需在外部方之间复制凭据。
- `gateway disclosure-notice 配置 摘录编号 reaffirm|correct|withdraw [说明]`：登记正式状态更新并返回签名状态工件。`reaffirm` 确认当前仍有效；`withdraw` 撤回披露，旧摘录仅保留历史证明力；`correct` 在同一授权范围内换发更正版摘录（新 `excerptId`，事实锚点不变，行内 `corrects` 指回旧摘录），更正通知同时携带并签名封装更正版摘录。
- `gateway disclosure-audit 配置`：复核全部摘录与状态工件的签名、摘要、受众、与原放行回执/材料的绑定以及更正链，输出 `{ excerpts, notices, issues }`，有问题时退出码 2。

外部核验方使用离线工具（只读取传入的摘录、状态文件和公钥，不读配置/数据库、不联网；其依赖闭包只有 Node 内置密码库与协议校验模块）：

```
node bin/verify-disclosure.js --excerpt 摘录.json --key disclosure-public.pem \
  --audience coop-north [--status 状态更新.json ...]
```

判定结果 `verdict` 与退出码：

| 判定 | 含义 | 退出码 |
| --- | --- | --- |
| `current` | 摘录签名/摘要有效且受众匹配，手上最新的已链接正式更新为 `reaffirm` | 0 |
| `historical` | 摘录真实，但最新链接更新为 `correct`（附可验证更正版）或 `withdraw`：旧摘录只是历史有效 | 0 |
| `indeterminate` | 没有状态更新，或更新签名/摘要失败、目标摘录或受众不匹配、更正版缺失、最新更新互相冲突：证据不足以判断 | 3 |
| `invalid` | 摘录本身结构、签名、摘要不合格，或 `--audience` 与摘录受众不一致、公钥不匹配 | 2 |

状态更新按 `target.excerptId` 与 `target.digest`（摘录规范声明的 SHA-256）绑定到具体摘录，并校验更新自身受众；多份更新以登记时间最新者为准，同一时刻出现互斥类型判为冲突。核验方应把收到的工件与披露印鉴公钥保存在本方受控目录；公钥由网关侧带外分发，摘录/更新按受众分别送达。

`npm run disclosure` 运行 `samples/disclosure-acceptance.js`：在临时目录用本地 OpenSSL 生成双站 mTLS 证书与三套 Ed25519 密钥，启动真实网关，经两条独立流办理 `factory/design` 的正式交付（回执 1）与 `mediation/design` 的已交付件（回执 2）及一件 `review-required` 待审核件（held，回执 3，拒绝出证）；分别为 `coop-north`（origin 范围）和 `coop-south`（core 范围）签发摘录，演示确认、更正（含更正版再确认）、撤回、篡改更新、跨受众与错公钥等离线判定，并逐字段断言任一方工件不含其他站点的签收号、摘要、材料编号与内部审核记录，最后核对审计名册、披露审计与原签收链审计（`issues: []`、尾端 3）以及发送端旧回执命令。
