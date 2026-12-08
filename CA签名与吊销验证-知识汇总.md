# CA 签名与吊销验证 · 知识汇总（第 3 章）

> 对应代码：`beginner/src/main/java/com/wex/itext/signatures/chapter03/`
> 环境：JDK 17 + iText 9.7.0 + Bouncy Castle

本章回答一个问题：**一份 PDF 签名，凭什么让第三方（Adobe、法院、审计）相信它？**

答案由三根支柱组成：

| 支柱 | 回答的问题 | 对应示例 |
|---|---|---|
| 证书链 | 签名者是谁，凭什么信他 | C3_01、C3_02 |
| 吊销状态 | 签的时候这张证书还有效吗 | C3_03 ~ C3_07 |
| 可信时间戳 | 签名发生在什么时刻 | C3_08 |

---

## 0. 本章示例地图

| 文件 | 主题 | 关键 API | 产物 |
|---|---|---|---|
| `C3_01_SignWithCAcert` | CA 证书签名基线（对照第 2 章自签名） | `getCertificateChain` / `signDetached` | `hello_cacert.pdf` |
| `C3_02_GetCrlUrl` | 证书信息全量查看（含 CRL 地址） | `CertificateUtil.getCRLURLs` + BC ASN.1 | 控制台输出 |
| `C3_03_SignWithCRLDefaultImp` | CRL 默认实现（自动找地址下载） | `new CrlClientOnline()` | `hello_cacert_crl_imp.pdf` |
| `C3_04_SignWithCRLOnline` | 手工指定 CRL 地址 | `new CrlClientOnline(url)` | `hello_cacert_crl.pdf` |
| `C3_05_SignWithCRLOffline` | 离线 CRL 文件 | `new CrlClientOffline(bytes)` | `hello_cacert_crl_offline.pdf` |
| `C3_06_GetOcspUrl` | 从证书读 OCSP 地址 | `CertificateUtil.getOCSPURL` | 控制台输出 |
| `C3_07_SignWithOCSP` | 用 OCSP 查吊销 | `new OcspClientBouncyCastle()` | `hello_cacert_ocsp.pdf` |
| `C3_08_GetTsaUrl` | 从证书读 TSA 地址 | `CertificateUtil.getTSAURL` | 控制台输出 |

> 三个 `Get*Url` 是"只读观察"示例，四个 `Sign*` 是"真的把证据写进签名"示例。先读后写，顺序不要颠倒。

---

## 1. 三个容易混的概念

| 概念 | 用什么算 | 用谁的密钥 | 作用 |
|---|---|---|---|
| 摘要（Digest） | SHA-256 等 | 不需要密钥 | 把任意长度内容压成固定长度指纹 |
| 签名（Signature） | 私钥对摘要运算 | 签名者私钥 | 证明"内容没变 + 是私钥持有者签的" |
| 证书（Certificate） | CA 私钥对"主体信息 + 公钥"签名 | CA 私钥 | 把"公钥"绑定到"身份"上 |

一句话：**摘要保证完整性，签名保证不可否认，证书保证身份可信**。PDF 签名 = 三者叠加，再加一个"时间"维度。

---

## 2. CA 与信任链

### 2.1 链的组成与顺序

```
leaf（终端实体，签名人的证书）
  ↑ 由 intermediate CA 签发
intermediate（中间 CA）
  ↑ 由 root CA 签发
root（根 CA，自签名，Subject == Issuer）
```

- **顺序不能乱**：`Certificate[] chain` 必须从 leaf 开始往上排。
- **中间证书不能省**：省了验签方就补不出路径，Adobe 会提示"签名有效性未知"。
- **根证书可以不传**：验签方本地信任库（Windows 证书存储 / Acrobat 的 AATL / 欧盟 EUTL）里通常已有；但根不在信任列表里时，链再完整也判"不受信任"。

### 2.2 链验证的两条硬规则

1. **名字衔接**：子证书的 `Issuer` == 父证书的 `Subject`
2. **签名可验**：子证书的签名能被父证书的公钥验通（`child.verify(parent.getPublicKey())`）

`C3_02` 的 `checkChainLinks()` 就是把这两条规则打印出来，可以直接看到链在哪一环断掉。

> 完整的 PKIX 验证（RFC 5280）远不止这两条，还包括：有效期、吊销状态、`BasicConstraints`（能否签发下级）、`KeyUsage.keyCertSign`、证书策略、名称约束、路径长度限制。两条硬规则只够判断"链是否接得上"，不够判断"链是否可信"。

### 2.3 常见失败原因

| 现象 | 根因 |
|---|---|
| 链只有一张证书 | p12 里只有 leaf，没带中间证书 |
| Issuer/Subject 对不上 | 链顺序错乱，或混入了别家 CA 的证书 |
| 根不在信任库 | 自建 CA 未导入客户端；或用了小众 CA 但没配 AATL |
| 证书链有、但状态"未知" | 缺吊销信息或缺时间戳（见第 6、7 节） |

---

## 3. X.509 v3 证书解剖

### 3.1 三段结构

```
Certificate
├── tbsCertificate        待签名部分：版本/序列号/签名算法/Issuer/Validity/Subject/公钥/扩展
├── signatureAlgorithm    签名算法标识（如 sha256WithRSAEncryption）
└── signatureValue        CA 对 tbsCertificate 的签名值
```

**证书里除了私钥，全都是公开信息**。你以为的"证书文件"，其实就是一张 CA 签过字的 JSON。

### 3.2 关键扩展（OID 速查）

| 扩展 | OID | 作用 | 备注 |
|---|---|---|---|
| BasicConstraints | 2.5.29.19 | 是否为 CA、路径长度 | CA 证书必须 critical |
| KeyUsage | 2.5.29.15 | 这把钥匙能干什么 | 签名需 `digitalSignature` / `nonRepudiation` |
| ExtendedKeyUsage | 2.5.29.37 | 用途细化 | 见 3.3 |
| SubjectAltName | 2.5.29.17 | 备用名称（DNS/IP/Email/UPN） | 身份校验收这里 |
| SubjectKeyIdentifier | 2.5.29.14 | 本证书公钥的哈希 | 用于配对 |
| AuthorityKeyIdentifier | 2.5.29.35 | 上级证书的 SKI | 加速找签发者 |
| CRLDistributionPoints | 2.5.29.31 | CRL 下载地址 | C3_02 打印的就是它 |
| AuthorityInfoAccess | 1.3.6.1.5.5.7.1.1 | 签发者信息（OCSP/CA Issuers） | C3_06 用它找 OCSP |
| SubjectInfoAccess | 1.3.6.1.5.5.7.1.11 | 主体自己提供的服务（TSA） | C3_08 用它找时间戳服务 |
| CertificatePolicies | 2.5.29.32 | 证书策略（CP/CPS） | 合规审计用 |

**critical 的含义**：标了 critical 的扩展，验签方**必须**理解并执行；不认识的 critical 扩展只能拒签。所以 CA 只会把"不可忽略"的约束标成 critical（如 BasicConstraints、部分 EKU）。

### 3.3 常用 EKU

| 用途 | OID |
|---|---|
| serverAuth（TLS 服务器） | 1.3.6.1.5.5.7.3.1 |
| clientAuth（TLS 客户端） | 1.3.6.1.5.5.7.3.2 |
| codeSigning（代码签名） | 1.3.6.1.5.5.7.3.3 |
| emailProtection | 1.3.6.1.5.5.7.3.4 |
| timeStamping（时间戳，必须 critical） | 1.3.6.1.5.5.7.3.8 |
| OCSPSigning（OCSP 响应签名） | 1.3.6.1.5.5.7.3.9 |
| 文档签名（Adobe） | 1.2.840.113583.1.1.5 |
| 文档签名（Microsoft） | 1.3.6.1.4.1.311.10.3.12 |

> 给 PDF 签名时，证书应含 `digitalSignature` 或 `nonRepudiation`。只有 `serverAuth` 的证书去签 PDF，多数阅读器会提示"用途不符"。

---

## 4. PKCS#12 容器（.p12 / .pfx）

| 项 | 说明 |
|---|---|
| 标准 | RFC 7292 |
| 扩展名 | `.p12`（OpenSSL/Netscape 习惯）、`.pfx`（Microsoft 习惯），同格式 |
| 内容 | 私钥 + 叶证书 + 证书链 + 别名（friendlyName/localKeyId）+ MAC 完整性校验 |
| 加密 | 整包口令（storepass）+ 私钥条目口令（keypass），通常相同 |
| Java 入口 | `KeyStore.getInstance("PKCS12")`，**没有** "PFX" 这个 type |

结构层级：

```
PFX
└── AuthSafe
    ├── ContentInfo(data)            → SafeBag(certBag) × N
    └── ContentInfo(encryptedData)   → SafeBag(pkcs8ShroudedKeyBag)
+ MacData（整包完整性）
```

要点：

- **可携带**，这是它相对 HSM 的最大优势，也是最大风险——文件泄露 = 私钥泄露。
- **同一 p12 里可以有多个别名**，代码里常写 `ks.aliases().nextElement()`，多证书时会随机拿到一个（C3_01~C3_07 都是这么写的，生产代码应按别名精确取）。
- `.pfx` 里若只有叶证书，`getCertificateChain()` 返回的数组就只有 1 个元素。

---

## 5. PDF 签名的内部机制

### 5.1 对象结构

```
签名字段（Widget/Annot）→ 指向签名字典 /V
签名字典 /V：
  /Type /Sig
  /Filter /Adobe.PPKLite
  /SubFilter /adbe.pkcs7.detached | /ETSI.CAdES.detached | /adbe.x509.rsa_sha1
  /ByteRange [0 1000 3500 4200]   ← 排除 /Contents 之外的全部字节
  /Contents <...CMS 二进制...>     ← 实际签名值
  /M (签名时间)  /Reason  /Location  /Name
```

**/ByteRange 是理解 PDF 签名的钥匙**：签名值写在 `/Contents` 里，而 `/Contents` 本身不能参与摘要计算，否则自己引用自己。所以摘要用的是"挖掉签名值之后剩下的全文"。

### 5.2 iText 的签名流程

```java
IExternalSignature pks = new PrivateKeySignature(pk, "SHA256", provider); // 私钥签名器
IExternalDigest digest  = new BouncyCastleDigest();                       // 摘要计算器
signer.signDetached(digest, pks, chain, crlList, ocspClient, tsaClient, estimatedSize, CryptoStandard.CMS);
```

内部做的事：

1. 计算 ByteRange 覆盖内容的摘要
2. 组织 SignedData：**signed attributes**（contentType、messageDigest、signingTime）+ 证书链
3. 用私钥签名，写入 `/Contents`
4. 把 CRL / OCSP 响应 / 时间戳令牌塞进 **unsigned attributes**（旁证，不参与签名，可事后追加）

**拆成两个接口的意义**：`IExternalSignature` 只要求"给我摘要、还我签名值"，因此能对接 HSM、UKey、云端签名服务；这些实现里私钥根本没进过 JVM 内存（见第 4 章 PKCS#11）。

### 5.3 CMS vs CAdES

| | CMS（PKCS#7） | CAdES |
|---|---|---|
| `/SubFilter` | `adbe.pkcs7.detached` | `ETSI.CAdES.detached` |
| 标准 | PKCS#7 / RFC 5652 | ETSI EN 319 122 |
| 吊销信息 | Adobe 私有属性 `adbe-revocationInfoArchival`（1.2.840.113583.1.1.8） | 标准属性 `id-aa-ets-revocationValues`（1.2.840.113549.1.9.16.2.23） |
| 适用 | 通用、Adobe 生态兼容性好 | 欧洲合规、长期归档（PAdES 基础） |

对本章而言：**传 `crlList` / `ocspClient` 之后，iText 会按 subfilter 自动选择写入位置**，你不需要手工拼属性。

---

## 6. 吊销验证

### 6.1 为什么需要吊销

证书有效期 1~3 年，但私钥可能**今天就泄露**。CA 无法收回已发出的证书，只能"宣告作废"：

- **过期（expired）**：自然到期，`notAfter` 已过
- **吊销（revoked）**：CA 主动作废，需查 CRL / OCSP 才知道

两者完全不同：过期不需要查，吊销必须查。

### 6.2 CRL（证书吊销列表）

- 由 CA 定期签发，包含：签发者、`thisUpdate`、`nextUpdate`、被吊销证书的**序列号 + 吊销时间 + 原因**
- 一张 CRL 覆盖该 CA 签发的**所有**证书 → 体积大（可能几 MB）
- 地址写在证书的 **CRLDP（2.5.29.31）** 扩展里

iText 的三种用法（正好对应三个示例）：

| 写法 | 含义 | 示例 |
|---|---|---|
| `new CrlClientOnline()` | 自动：遍历链，从每张证书的 CRLDP 取地址下载 | C3_03 |
| `new CrlClientOnline(url...)` | 手工指定地址（证书没写 CRLDP，或地址被墙时用） | C3_04 |
| `new CrlClientOffline(crlBytes)` | 离线：用已下载的 CRL 字节，完全不联网 | C3_05 |

关键行为：

- **取不到 CRL 不会抛异常**，只是签名里没有吊销信息。所以"签名成功"不代表"吊销已检查"。
- `CrlClientOffline` 要自己确认 CRL 没过期：`X509CRL.getNextUpdate()`（C3_05 就打印了它），并用 `crl.isRevoked(cert)` 自检。
- CRL 会显著增大签名容器，`estimatedSize` 传 0（自动估算）通常够用；用外部签名服务时建议手动给足空间。

### 6.3 OCSP（在线证书状态协议）

- 只查**一张证书**，实时返回 `good` / `revoked` / `unknown`
- 地址写在 **AIA（1.3.6.1.5.5.7.1.1）** 扩展的 `id-ad-ocsp`（1.3.6.1.5.5.7.48.1）描述里
- iText：`CertificateUtil.getOCSPURL(cert)` 读地址（C3_06），`new OcspClientBouncyCastle()` 发请求（C3_07）

### 6.4 CRL vs OCSP

| 维度 | CRL | OCSP |
|---|---|---|
| 粒度 | 全量列表 | 单张证书 |
| 实时性 | 周期性发布，有延迟 | 实时 |
| 体积 | 大 | 小 |
| 可用性 | 可离线缓存 | 必须联网 |
| 隐私 | 不暴露查询目标 | 会向 CA 暴露"谁在验谁" |
| 失败模式 | 下载失败 → 无信息 | 超时 → 无信息 |
| 嵌入签名后 | 永久可离线验证 | 同样可嵌入（含响应签名） |

实践建议：**两个都传**（`crlList` + `ocspClient`），让验签方按自己支持的方式取用；只传一个也不算错，但覆盖面窄。

---

## 7. 可信时间戳（TSA）

### 7.1 为什么必须有时间

签名值本身**不含可信时间**：`/M` 是签名者自己写的，改系统时间就能伪造。而验签要判断的是"**签名那一刻证书是否有效**"。这个"那一刻"必须由第三方背书——这就是 TSA（Time-Stamping Authority）。

RFC 3161 的流程：

```
客户端 ──TSQ（待签数据的时间戳请求，含摘要）──▶ TSA
客户端 ◀──TSR（时间戳令牌 TSTInfo：genTime + 精度 + 序列号 + 策略）── TSA 私钥签名
```

令牌被写入 CMS 的 unsigned attribute `signatureTimeStampToken`（1.2.840.113549.1.9.16.2.14）。

### 7.2 TSA 地址与证书要求

| 项 | 要求 |
|---|---|
| 地址写在哪 | **SIA（SubjectInfoAccess，1.3.6.1.5.5.7.1.11）** 扩展，`id-ad-timeStamping`（1.3.6.1.5.5.7.48.3） |
| TSA 证书 EKU | 必须含 `id-kp-timeStamping`（1.3.6.1.5.5.7.3.8），且 **critical** |
| 易错点 | 不是 AIA！AIA 描述"签发者在哪"，SIA 描述"主体自己能提供什么服务" |

> 普通签名证书的链上**不会有** SIA，所以 `C3_08` 跑出来多半是"未声明 TSA 服务地址"，这是正常的。TSA 地址通常由签名系统单独配置，或从 TSA 供应商文档获取。

### 7.3 iText 用法

```java
ITSAClient tsaClient = new TSAClientBouncyCastle("http://freetsa.org/tsr"); // 或带账号密码的重载
signer.signDetached(digest, pks, chain, crlList, ocspClient, tsaClient, 0, CryptoStandard.CMS);
```

- 公共 TSA：FreeTSA、DigiCert、Sectigo 等，测试可用，生产建议用付费服务（有 SLA、有审计）
- 时间戳是**签名那一刻**产生的，事后无法补盖——这一条决定了"过期的签名救不回来"

---

## 8. 有效性判定：一张时间轴 + 三张表

```
notBefore ────────── 有效期 ────────── notAfter ──────────▶ 今天
                t0（签名）                                 t1（验签）
```

**验证规则（RFC 5280 + PAdES）**：验签使用的"验证时间"取值顺序是

1. 有可信时间戳 → 用 TSA 的 `genTime`
2. 没有 → 用当前时间（或签名自报时间，但可信度低，阅读器会降级提示）

### 8.1 判定矩阵

| 签名时刻证书状态 | 有没有时间戳 | 今天证书状态 | 阅读器结论 |
|---|---|---|---|
| 有效 | 有 | 已过期 | ✅ **仍有效**（时间戳证明签名在有效期内） |
| 有效 | 无 | 已过期 | ⚠️ 有效性未知（无法证明当时有效） |
| 已过期 | 任意 | 已过期 | ❌ 无效（签名时就已过期） |
| 有效 | 任意 | 已被吊销 | ❌ 无效（除非吊销发生在签名之后，且有时间戳佐证） |
| 任意 | 任意 | 链追不到根 | ⚠️ 身份未知（签名完整性可能仍 OK） |

### 8.2 实例（本章的证书场景）

- 某证书有效期 `2022-10-21 ~ 2025-10-20`
- 今天（2026-12）拿它签 PDF：技术上能签出来，但验签必然判"证书已过期"
- 若在 2024 年就用它签过、并加盖了时间戳：**今天依然有效**，哪怕证书早已过期
- 若在 2024 年签过但没加时间戳：现在只能显示"有效性未知"，救不回来

### 8.3 LTV 与 DSS

- **LTV（Long-Term Validation）**：让签名在证书过期、CA 停服后仍可验证
- **DSS（Document Security Store）**：PDF 2.0 / PAdES 定义的文档级"证据仓库"，把证书、CRL、OCSP 响应、时间戳集中存放于文档
- 本章示例只在**签名时**嵌入证据；真实长期归档还要在签名后追加 **DSS + 文档时间戳**（iText 9.x 提供 `LtvVerification`）

---

## 9. 逐节代码要点

### C3_01 · CA 证书签名基线

```java
Certificate[] chain = ks.getCertificateChain(alias);   // 完整链
signer.signDetached(digest, pks, chain, null, null, null, 0, CryptoStandard.CMS);
```

- 与第 2 章相比，**代码一行不变**，唯一变量是"证书从哪来"
- 三个 `null` = 不做 CRL、不做 OCSP、不加时间戳 → 这就是"能签但不可信"的最小样本
- 观察点：Acrobat 打开后看"签名者身份"是可信还是未知

### C3_02 · 证书信息全量查看

- 主体功能已扩展到：基本字段 + 全部扩展 + 链衔接检查
- 关键调用：`CertificateUtil.getCRLURLs(cert)` → `List<String>`（不保证非空）
- 扩展解析策略：JDK 原生 getter 优先，拿不到的用 BC ASN.1 兜底，未知扩展打印截断的 DER hex
- 用途：任何"为什么不信任"的排查，第一步都是跑它

### C3_03 · CRL 默认实现

```java
crlList.add(new CrlClientOnline());
```

- 无参构造 = 自动模式：沿链逐张证书读 CRLDP 下载
- 证书没有 CRLDP（如本地自签名 stub）时，静默跳过
- 这是"最省事"的写法，也最容易误以为"已经检查过吊销了"

### C3_04 · 手工指定 CRL 地址

```java
ICrlClient crlClient = new CrlClientOnline("https://crl.cacert.org/revoke.crl");
```

- 适用于：证书没写 CRLDP、CRLDP 地址不可达、或需要用镜像/内网 CRL 服务
- 多个地址可写成 `new CrlClientOnline(url1, url2)`

### C3_05 · 离线 CRL

```java
ICrlClient crlClient = new CrlClientOffline(baos.toByteArray());
System.out.println("CRL valid until: " + crl.getNextUpdate());
System.out.println("Certificate revoked: " + crl.isRevoked(chain[0]));
```

- 完全不联网，适合内网/隔离环境
- **必须自己检查 `nextUpdate`**：过期的 CRL 等于没有
- `isRevoked` 顺带做一次自检，能提前发现"证书已被吊销"这种致命问题

### C3_06 · 读 OCSP 地址

- `CertificateUtil.getOCSPURL(cert)` → `String`，无则 `null`
- 地址来自 AIA 扩展的 `id-ad-ocsp`
- 老 API 提醒：`cert.getSubjectDN()` 已废弃，应使用 `getSubjectX500Principal()`

### C3_07 · OCSP 签名

```java
IOcspClient ocspClient = new OcspClientBouncyCastle();
signer.signDetached(digest, pks, chain, null, ocspClient, null, 0, CryptoStandard.CMS);
```

- 一个证书一次 HTTP 请求，比拉整份 CRL 快
- 响应本身带签名，可离线校验真伪
- 证书没有 AIA/OCSP 地址时，客户端不产生任何数据（同样不报错）

### C3_08 · 读 TSA 地址

- `CertificateUtil.getTSAURL(cert)` → `String`，来源是 SIA 而非 AIA
- 普通签名证书几乎都没有 SIA，输出"未声明"属正常
- 真正用 TSA 是 `new TSAClientBouncyCastle(url)`，不在本节演示

---

## 10. 排错清单（阅读器提示 → 原因 → 修法）

| Adobe 提示 | 根因 | 修法 |
|---|---|---|
| 签名者身份未知 | 根/中间证书不在信任库，或链不完整 | 补中间证书；把根导入"受信任证书"；换用 AATL 内的 CA |
| 签名有效性未知 | 缺时间戳或缺吊销信息 | 加 TSA；补 CRL/OCSP；或追加 DSS |
| 证书已过期 | 签名时刻不在有效期内（或无时间戳无法排除） | 换有效证书重签；历史签名只能靠时间戳自证 |
| 文档自签名后被修改 | 增量更新覆盖/重排了原内容 | 二次修改必须用 append mode（`PdfSigner` 默认追加） |
| 签名与文档内容不符 | ByteRange 被改、PDF 被工具重写 | 用原文件重签，检查中转工具是否重排 PDF |
| 字段已存在 | 同名字段重复签名 | 换字段名，或用追加模式签已有空字段 |

---

## 11. 生产落地清单

1. **密钥托管**：私钥进 HSM / UKey（PKCS#11）或云 KMS，禁止明文落盘；p12 仅用于开发测试
2. **证书链完整**：签名前用 `C3_02` 跑一遍，确认能一路追到信任锚
3. **吊销信息**：CRL + OCSP 双通道；内网环境准备离线 CRL 并定期更新
4. **可信时间戳**：必须有，且用付费 TSA（有 SLA）
5. **长期归档**：签名后追加 DSS + 文档时间戳（LTV），应对 5~30 年留存要求
6. **算法敏捷**：SHA-256 及以上、RSA ≥ 2048 或 ECC P-256；预留国密（SM2/SM3）切换路径
7. **审计**：记录谁在什么时间用什么证书签了哪个文件（哈希留档）
8. **合规**：国内《电子签名法》第 13 条"可靠电子签名"四要件；欧盟 eIDAS QES 要求 QSCD 硬件

> 国密场景走的是 SDF（GM/T 0018）/ SKF（GM/T 0016）接口，不是 PKCS#11；多数国密设备另提供 PKCS#11 封装层。

---

## 12. 速查

### 12.1 常用命令

```powershell
# 查看 p12/pfx（别名、链、有效期、扩展）
keytool -list -v -storetype PKCS12 -keystore zszj_qm.pfx

# 拆出私钥与证书（会提示口令）
openssl pkcs12 -in zszj_qm.pfx -info -nodes

# 查看 CRL 内容
openssl crl -in revoke.crl -inform DER -text -noout

# 直接测 OCSP
openssl ocsp -issuer ca.crt -cert leaf.crt -url http://ocsp.example.com -resp_text
```

### 12.2 iText 类职责

| 类 | 职责 |
|---|---|
| `PdfSigner` | 签名主控：外观、字段、`signDetached` |
| `PrivateKeySignature` | 私钥签名器（可指向本地私钥或 HSM provider） |
| `BouncyCastleDigest` | 摘要计算器 |
| `CertificateUtil` | 读证书里的 URL（CRL/OCSP/TSA）、解析扩展 |
| `CrlClientOnline` / `CrlClientOffline` | CRL 获取（在线/离线） |
| `OcspClientBouncyCastle` | OCSP 查询 |
| `TSAClientBouncyCastle` | 时间戳令牌获取 |
| `SignerProperties` | 签名字段名、原因、地点、外观矩形 |

### 12.3 规范索引

| 主题 | 规范 |
|---|---|
| 证书与路径验证 | RFC 5280 |
| 吊销列表 | RFC 5280 §5 |
| 在线状态协议 | RFC 6960（OCSP） |
| 时间戳协议 | RFC 3161 |
| PKCS#12 容器 | RFC 7292 |
| CMS 签名结构 | RFC 5652 |
| PDF 签名与 DSS | ISO 32000-2；ETSI EN 319 142（PAdES） |
| 中国电子签名 | 《电子签名法》第 13、14 条 |

---

## 附：本章代码的已知问题与修复状态

| 位置 | 问题 | 状态 |
|---|---|---|
| `C3_04` / `C3_05` / `C3_07` | 写死 `c:/home/blowagie/key.properties` | ✅ 已改为 `ClasspathUtil.getResourcePath("encryption/key.properties")` |
| 同上三个文件 | `ks.load(new FileInputStream(path))` 未走 classpath | ✅ 已统一改为 `ClasspathUtil.getResourcePath(path)` |
| `C3_05` | 读 CRL 时按 1024 字节整块写入，尾部会混入脏数据 | ✅ 已改为按实际读取长度写入 |
| `C3_06` | `cert.getSubjectDN()` 已废弃 | ✅ 已改为 `getSubjectX500Principal()` |
| 全部 `Sign*` 示例 | `SRC = "./src/test/resources/pdfs/hello.pdf"` 实际不存在（文件在 `src/main/resources/pdfs/`） | ⚠️ 仍待修：应改为 classpath 读取 |
| `C3_05` | 依赖的 `src/test/resources/encryption/revoke.crl` 不在仓库中 | ⚠️ 运行前需自行下载 CRL |
| `C3_03` ~ `C3_07` | 本地示例证书无 CRLDP/OCSP 地址，跑不出联网效果 | ℹ️ 预期行为，换真实 CA 证书才有输出 |
