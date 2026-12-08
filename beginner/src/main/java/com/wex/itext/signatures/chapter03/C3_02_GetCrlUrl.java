package com.wex.itext.signatures.chapter03;

// iText 工具类：从 X.509 证书中提取 CRL（证书吊销列表）分发地址等扩展信息
import com.itextpdf.signatures.CertificateUtil;

// 项目工具：将 Classpath 相对路径解析为文件系统绝对路径
import com.wex.itext.signatures.ClasspathUtil;
// Bouncy Castle：安全提供者 + ASN.1 解析工具
// 证书扩展的值是 DER 编码的 ASN.1 结构，JDK 只给了少数几个 getter，
// 想拿到 AIA、密钥标识、证书策略这类扩展的内部字段，需要借助 BC 的 asn1.x509 包自己解析
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.x509.AccessDescription;
import org.bouncycastle.asn1.x509.AuthorityInformationAccess;
import org.bouncycastle.asn1.x509.AuthorityKeyIdentifier;
import org.bouncycastle.asn1.x509.CertificatePolicies;
import org.bouncycastle.asn1.x509.PolicyInformation;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

// Java 标准库：IO 流、密码学、证书、时间与集合
import java.io.FileInputStream;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Security;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.security.interfaces.DSAParams;
import java.security.interfaces.DSAPublicKey;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.time.temporal.ChronoUnit;
import java.util.Collection;
import java.util.Date;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Properties;
import java.util.Set;

/**
 * 第3章第2节：输出证书中包含的全部信息（含 CRL 分发地址）
 * <p>
 * 本示例遍历 PKCS#12 密钥库中的整条证书链，逐张打印证书的全部可见信息：
 * 身份（主题 / 颁发者）、有效期、签名算法、公钥、SHA-256 指纹，
 * 以及全部 X.509 v3 扩展（密钥用途、扩展密钥用途、基本约束、主体备用名、
 * CRL 分发点、OCSP 地址、密钥标识、证书策略……），最后自检整条链的签发关系。
 * <p>
 * 重要认知：证书里的一切内容都是<b>公开</b>的 —— 它本质上是「CA 的签名 + 你的公钥 + 一堆声明」，
 * 因此 .cer / .crt 可以随意分发；真正需要保密的是 .p12 里的私钥。
 * <p>
 * 前置知识（CA 与吊销机制）：
 * <ul>
 *   <li><b>为什么需要吊销</b>：证书一旦签发，有效期通常是一到三年。但私钥可能提前泄露、
 *       公司可能更名、员工可能离职。若证书只能靠「到期」失效，那这段时间内冒用者依然畅通无阻，
 *       因此 CA 提供了「提前作废」的机制 —— 吊销（Revocation）</li>
 *   <li><b>CRL</b>（Certificate Revocation List，证书吊销列表）：由 CA 周期性发布的一份
 *       「作废证书清单」，列出被吊销证书的序列号与吊销时间。验签方下载它，
 *       与待验证书的序列号比对，即可判断该证书是否仍然有效</li>
 *   <li><b>CRL Distribution Points</b>（CRL 分发点）：CA 在签发证书时写入的一个 X.509 v3 扩展，
 *       内容就是「我的 CRL 发布在哪些 URL 上」。{@link CertificateUtil#getCRLURLs} 解析的正是
 *       这个扩展 —— 所以本示例不需要任何网络请求或额外配置，地址直接来自证书本身</li>
 *   <li><b>OCSP</b>（Online Certificate Status Protocol，在线证书状态协议）：比 CRL 更实时，
 *       一张证书查一次，不必下载整份清单；对应扩展叫 AIA（Authority Information Access）。
 *       生产环境常见做法是「OCSP 为主、CRL 兜底」</li>
 *   <li><b>链的顺序</b>：数组下标 0 是终端实体证书（leaf），其后依次是中间 CA 证书与根 CA 证书。
 *       CRL 的发布者永远是「签发该证书的那一级 CA」，因此链上每张证书通常指向不同的分发地址</li>
 * </ul>
 * <p>
 * 与上一节（C3_01）的关系：C3_01 签名时把 crlList / ocspClient 传了 null，
 * 意味着「不做吊销检查」；本节演示的正是补齐这项检查所必需的第一手信息。
 */
public class C3_02_GetCrlUrl {
    /**
     * KeyUsage 九个比特位的中文含义，顺序与 X.509 规范一致（bit 0 → bit 8）
     */
    private static final String[] KEY_USAGE_NAMES = {
            "digitalSignature（数字签名，验签用，PDF 签名必需）",
            "nonRepudiation / contentCommitment（不可否认，电子签名效力关键）",
            "keyEncipherment（密钥加密，如 RSA 传输对称密钥）",
            "dataEncipherment（数据加密）",
            "keyAgreement（密钥协商，如 ECDH）",
            "keyCertSign（签发下级证书，仅 CA 拥有）",
            "cRLSign（签发 CRL）",
            "encipherOnly（仅加密，需配合 keyAgreement）",
            "decipherOnly（仅解密，需配合 keyAgreement）"
    };

    /** 打印时间时统一使用的格式 */
    private static final DateTimeFormatter TIME_FORMAT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    /**
     * 主方法：加载密钥库，打印证书链中每张证书的全部信息，并自检链的完整性
     * <p>
     * 执行流程：
     * <ol>
     *   <li>读取 signkey.properties，取得 p12 路径与访问口令</li>
     *   <li>注册 Bouncy Castle 安全提供者</li>
     *   <li>以 PKCS#12 类型打开密钥库，取出别名对应的证书链</li>
     *   <li>逐张打印证书信息（身份、有效期、公钥、全部 X.509 v3 扩展）</li>
     *   <li>校验链内相邻证书的签发关系，确认能否构成可用的信任路径</li>
     * </ol>
     *
     * @param args 命令行参数（本示例未使用）
     * @throws IOException              文件读写异常
     * @throws GeneralSecurityException 密码学操作异常（如口令错误导致密钥库打不开）
     */
    public static void main(String[] args) throws IOException, GeneralSecurityException {
        Properties properties = new Properties();

        // 读取配置文件：PRIVATE 为 p12 密钥库路径，PASSWORD 为访问口令
        // 注意：路径必须与实际文件位置一致，否则会抛出 FileNotFoundException
        properties.load(new FileInputStream(ClasspathUtil.getResourcePath("encryption/signkey.properties")));
        // 从配置中读取 p12 密钥库路径（取值如 encryption/certificate.p12）
        String path = properties.getProperty("PRIVATE");
        // 从配置中读取口令；PKCS#12 的 storepass 与 keypass 在此复用同一个值
        char[] pass = properties.getProperty("PASSWORD").toCharArray();

        // 注册 Bouncy Castle 为安全提供者，使 JDK 能使用 BC 提供的密码学算法
        BouncyCastleProvider provider = new BouncyCastleProvider();
        Security.addProvider(provider);
        // 以 PKCS#12 类型打开密钥库。打开动作本身就是「用口令解密 + 校验 MAC」，
        // 口令错误会在此处直接抛出异常
        KeyStore ks = KeyStore.getInstance("pkcs12", provider.getName());
        ks.load(new FileInputStream(ClasspathUtil.getResourcePath(path)), pass);
        // 取出密钥库中的第一个别名（本示例只有一个身份条目）
        String alias = ks.aliases().nextElement();
        // 获取完整证书链：下标 0 为终端实体证书，其后为中间 CA / 根 CA 证书
        // 注意：getCertificateChain 只返回证书（不含私钥），读取证书信息无需私钥参与
        Certificate[] chain = ks.getCertificateChain(alias);
        // 防御性判断：若别名指向的是 trustedCertEntry（仅受信任证书条目），chain 会是 null
        if (chain == null || chain.length == 0) {
            System.out.println("别名 [" + alias + "] 下没有证书链：可能是仅含受信任证书的条目，而非身份条目");
            return;
        }

        // 逐张打印证书的全部信息
        for (int i = 0; i < chain.length; i++) {
            // 向下转型为 X.509 证书：只有 X.509 结构才带扩展（Extensions），绝大多数信息都在扩展里
            printCertificate(i, chain.length, (X509Certificate) chain[i]);

        }
        // 链完整性自检：相邻两张证书的「颁发者 / 主题」能否对上、签名能否验通
        checkChainLinks(chain);
    }

    /**
     * 打印单张 X.509 证书的全部可见信息
     * <p>
     * 一张 X.509 v3 证书在 ASN.1 上是「三段式」结构，下面的输出顺序与它一一对应：
     * <ol>
     *   <li><b>tbsCertificate</b>（待签名部分）：版本、序列号、签名算法、颁发者、有效期、主题、公钥、扩展</li>
     *   <li><b>signatureAlgorithm</b>：CA 用哪种算法对上面这段内容签名</li>
     *   <li><b>signatureValue</b>：CA 的签名值本身，也就是「CA 的盖章」</li>
     * </ol>
     * 换句话说：一张证书 = CA 对「你的公钥 + 你的身份 + 一堆约束条件」的一次签名背书。
     *
     * @param index 证书在链中的下标（0 为终端实体证书）
     * @param total 链的总长度
     * @param cert  待打印的 X.509 证书
     * @throws IOException              解析扩展时的 IO 异常
     * @throws GeneralSecurityException 证书解析异常
     */
    private static void printCertificate(int index, int total, X509Certificate cert)
            throws IOException, GeneralSecurityException {
        System.out.println();
        System.out.println("==================== 证书 [" + index + "] / 共 " + total + " 张 ====================");
        System.out.println("链中角色      : " + roleOf(index, total, cert));
        System.out.println("版本          : " + versionName(cert.getVersion()));
        // 序列号是 CA 内部唯一标识一张证书的编号，查 CRL、写吊销记录时都靠它定位
        System.out.println("序列号        : " + hex(cert.getSerialNumber().toByteArray())
                + "（十进制 " + cert.getSerialNumber() + "）");
        System.out.println("主题 Subject  : " + cert.getSubjectX500Principal());
        System.out.println("颁发者 Issuer : " + cert.getIssuerX500Principal());
        System.out.println("生效时间      : " + format(cert.getNotBefore()));
        System.out.println("失效时间      : " + format(cert.getNotAfter()));
        System.out.println("有效期状态    : " + validityState(cert));
        System.out.println("签名算法      : " + cert.getSigAlgName() + "（OID " + cert.getSigAlgOID() + "）");
        // 公钥是证书里最有用的内容：验签方用它验证「这份签名是不是你做的」
        System.out.println("公钥          : " + keyDescription(cert.getPublicKey()));
        System.out.println("是否自签名    : " + (isSelfSigned(cert) ? "是（主题 = 颁发者，自己签自己）" : "否（由上级 CA 签发）"));
        // 指纹 = 整张证书 DER 编码的 SHA-256 摘要，相当于证书的「身份证号」，跨工具比对证书时最常用
        System.out.println("SHA-256 指纹  : " + fingerprint(cert));
        printExtensions(cert);
        String ocspurl = CertificateUtil.getOCSPURL(cert);
        if (ocspurl == null) {
            System.out.println("  → 该证书未声明 OCSP 服务地址（无 SIA OCSP 访问描述）");
        } else {
            System.out.println("  → " + ocspurl);
        }
        String tsaUrl = CertificateUtil.getTSAURL(cert);
        if (tsaUrl == null) {
            System.out.println("  → 该证书未声明 TSA 服务地址（无 SIA 时间戳访问描述）");
        } else {
            System.out.println("  → " + tsaUrl);
        }
    }

    /**
     * 打印证书携带的全部 X.509 v3 扩展
     * <p>
     * 扩展（Extensions）是 v3 证书的灵魂：证书「能做什么、不能做什么」几乎都由它规定。
     * 每个扩展都带一个 critical（关键）标记：验签方遇到<b>不认识的关键扩展必须拒绝整张证书</b>，
     * 遇到不认识的非关键扩展才可以忽略 —— 这是 X.509 的向前兼容设计。
     *
     * @param cert 待解析的证书
     * @throws IOException              解析 CRL 分发点时的 IO 异常
     * @throws GeneralSecurityException 证书解析异常
     */
    private static void printExtensions(X509Certificate cert) throws IOException, GeneralSecurityException {
        System.out.println("—— X.509 v3 扩展 ——");
        // handled 记录已经「认识并解释过」的 OID，剩下的统一按原始 DER 十六进制输出，避免遗漏
        Set<String> handled = new LinkedHashSet<>();

        // ① 基本约束：声明「这张证书是不是 CA、还能往下再签发几层」
        //    getBasicConstraints() 返回 -1 表示不是 CA；返回路径长度表示还能再挂几级 CA
        if (cert.getExtensionValue("2.5.29.19") != null) {
            handled.add("2.5.29.19");
            int pathLen = cert.getBasicConstraints();
            String value = pathLen < 0
                    ? "CA=FALSE（不是 CA，不能签发下级证书，只能证明自身身份）"
                    : "CA=TRUE，pathLen=" + (pathLen == Integer.MAX_VALUE ? "未限制" : pathLen);
            System.out.println("  " + criticalTag(cert, "2.5.29.19") + " 基本约束 BasicConstraints（2.5.29.19）：" + value);
        }

        // ② 密钥用途：用 9 个比特位精确限定「这把钥匙只能开哪几把锁」
        boolean[] keyUsage = cert.getKeyUsage();
        if (keyUsage != null) {
            handled.add("2.5.29.15");
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < keyUsage.length && i < KEY_USAGE_NAMES.length; i++) {
                if (keyUsage[i]) {
                    if (sb.length() > 0) {
                        sb.append("、");
                    }
                    sb.append(KEY_USAGE_NAMES[i]);
                }
            }
            System.out.println("  " + criticalTag(cert, "2.5.29.15") + " 密钥用途 KeyUsage（2.5.29.15）：" + sb);
        }

        // ③ 扩展密钥用途：面向具体应用场景的用途限制（PDF 文档签名常见 Adobe / Microsoft 文档签名用途）
        List<String> extendedKeyUsage = cert.getExtendedKeyUsage();
        if (extendedKeyUsage != null) {
            handled.add("2.5.29.37");
            for (String oid : extendedKeyUsage) {
                System.out.println("  " + criticalTag(cert, "2.5.29.37") + " 扩展密钥用途 ExtendedKeyUsage（2.5.29.37）："
                        + oid + " → " + ekuName(oid));
            }
        }

        // ④ 主体备用名：除 DN 之外还能绑定的其他身份（域名、邮箱、IP 等）
        Collection<List<?>> altNames = cert.getSubjectAlternativeNames();
        if (altNames != null) {
            handled.add("2.5.29.17");
            for (List<?> altName : altNames) {
                Integer type = (Integer) altName.get(0);
                Object value = altName.get(1);
                System.out.println("  " + criticalTag(cert, "2.5.29.17") + " 主体备用名 SubjectAltName（2.5.29.17）："
                        + sanTypeName(type) + " = " + value);
            }
        }

        // ⑤ CRL 分发点：本节原示例的主角 —— 告诉验签方「去哪下载这份吊销名单」
        if (cert.getExtensionValue("2.5.29.31") != null) {
            handled.add("2.5.29.31");
            List<String> crlUrls = CertificateUtil.getCRLURLs(cert);
            if (crlUrls == null || crlUrls.isEmpty()) {
                System.out.println("  " + criticalTag(cert, "2.5.29.31")
                        + " CRL 分发点 CRLDistributionPoints（2.5.29.31）：扩展存在，但未解析出可下载地址");
            } else {
                for (String url : crlUrls) {
                    System.out.println("  " + criticalTag(cert, "2.5.29.31")
                            + " CRL 分发点 CRLDistributionPoints（2.5.29.31）：" + url);
                }
            }
        }

        // ⑥ 权威信息访问（AIA）：常放 OCSP 应答地址与颁发者证书下载地址，比 CRL 更实时
        byte[] aiaRaw = cert.getExtensionValue("1.3.6.1.5.5.7.1.1");
        if (aiaRaw != null) {
            handled.add("1.3.6.1.5.5.7.1.1");
            // 扩展值外面套了一层 OCTET STRING，先剥掉外壳，再按 AIA 的 ASN.1 结构解析
            AuthorityInformationAccess aia = AuthorityInformationAccess
                    .getInstance(ASN1OctetString.getInstance(aiaRaw).getOctets());
            for (AccessDescription description : aia.getAccessDescriptions()) {
                System.out.println("  " + criticalTag(cert, "1.3.6.1.5.5.7.1.1")
                        + " 权威信息访问 AuthorityInfoAccess（1.3.6.1.5.5.7.1.1）："
                        + description.getAccessMethod().getId() + " = " + description.getAccessLocation().getName());
            }
        }

        // ⑦ 密钥标识：SKI 标识「这张证书里的公钥」，AKI 标识「签发者那张证书里的公钥」
        //    两者是链构建的快捷方式：子证书的 AKI 必须等于父证书的 SKI
        byte[] subjectKeyIdRaw = cert.getExtensionValue("2.5.29.14");
        if (subjectKeyIdRaw != null) {
            handled.add("2.5.29.14");
            // 同样的「剥两层 OCTET STRING」：外层是 extnValue，内层才是 SubjectKeyIdentifier 本身
            byte[] keyId = ASN1OctetString
                    .getInstance(ASN1OctetString.getInstance(subjectKeyIdRaw).getOctets()).getOctets();
            System.out.println("  " + criticalTag(cert, "2.5.29.14")
                    + " 主体密钥标识 SubjectKeyIdentifier（2.5.29.14）：" + hex(keyId));
        }
        byte[] authorityKeyIdRaw = cert.getExtensionValue("2.5.29.35");
        if (authorityKeyIdRaw != null) {
            handled.add("2.5.29.35");
            AuthorityKeyIdentifier authorityKeyId = AuthorityKeyIdentifier
                    .getInstance(ASN1OctetString.getInstance(authorityKeyIdRaw).getOctets());
            byte[] keyId = authorityKeyId.getKeyIdentifier();
            System.out.println("  " + criticalTag(cert, "2.5.29.35")
                    + " 权威密钥标识 AuthorityKeyIdentifier（2.5.29.35）："
                    + (keyId == null ? "未包含密钥标识" : hex(keyId)));
        }

        // ⑧ 证书策略：CA 声明「签发这张证书时遵循了哪套规范」（如 CA/B Forum 的 DV / OV / EV 策略 OID）
        byte[] policiesRaw = cert.getExtensionValue("2.5.29.32");
        if (policiesRaw != null) {
            handled.add("2.5.29.32");
            CertificatePolicies policies = CertificatePolicies
                    .getInstance(ASN1OctetString.getInstance(policiesRaw).getOctets());
            for (PolicyInformation policy : policies.getPolicyInformation()) {
                System.out.println("  " + criticalTag(cert, "2.5.29.32")
                        + " 证书策略 CertificatePolicies（2.5.29.32）：" + policy.getPolicyIdentifier().getId());
            }
        }

        // ⑨ 其余扩展统一原样输出，避免出现「证书里有内容却看不到」的情况
        Set<String> remaining = new LinkedHashSet<>();
        if (cert.getCriticalExtensionOIDs() != null) {
            remaining.addAll(cert.getCriticalExtensionOIDs());
        }
        if (cert.getNonCriticalExtensionOIDs() != null) {
            remaining.addAll(cert.getNonCriticalExtensionOIDs());
        }
        remaining.removeAll(handled);
        for (String oid : remaining) {
            System.out.println("  " + criticalTag(cert, oid) + " 未分类扩展 " + oid + "：DER "
                    + shortHex(cert.getExtensionValue(oid)));
        }
        if (remaining.isEmpty() && handled.isEmpty()) {
            System.out.println("  （本证书未携带任何 X.509 v3 扩展）");
        }
    }

    /**
     * 校验证书链内相邻证书的签发关系
     * <p>
     * 链能成立需要同时满足两条规则：
     * <ol>
     *   <li>子证书的 Issuer 必须等于父证书的 Subject（名字对得上）</li>
     *   <li>子证书的签名必须能用父证书的公钥验通（密码学证据对得上）</li>
     * </ol>
     * 只满足第一条并不够 —— 任何人都能把自己证书的 Issuer 写成某个知名 CA 的名字。
     *
     * @param chain 证书链，下标 0 为终端实体证书
     */
    private static void checkChainLinks(Certificate[] chain) {
        System.out.println();
        System.out.println("==================== 证书链完整性自检 ====================");
        System.out.println("链长度：" + chain.length + "（[0] 终端实体 → [" + (chain.length - 1) + "] 链顶）");
        for (int i = 0; i < chain.length - 1; i++) {
            X509Certificate child = (X509Certificate) chain[i];
            X509Certificate parent = (X509Certificate) chain[i + 1];
            // 规则一：名字是否衔接
            boolean issuerMatches = child.getIssuerX500Principal().equals(parent.getSubjectX500Principal());
            // 规则二：父证书公钥能否验通子证书的签名
            boolean signatureValid;
            try {
                child.verify(parent.getPublicKey());
                signatureValid = true;
            } catch (GeneralSecurityException e) {
                signatureValid = false;
            }
            System.out.printf("[%d] → [%d]  颁发者匹配=%s  签名验通=%s%n", i, i + 1, issuerMatches, signatureValid);
        }
        // 链顶必须是自签名证书，否则说明链上还缺证书，验签方无法到达信任锚
        X509Certificate top = (X509Certificate) chain[chain.length - 1];
        System.out.println("链顶自签名校验：" + (isSelfSigned(top)
                ? "通过（可作为信任锚）"
                : "失败（顶部证书不是自签名根，链仍不完整）"));
        System.out.println("提示：以上仅验证链内相邻证书的签发关系；完整的 PKIX 校验还需检查有效期、"
                + "吊销状态（CRL / OCSP）、证书策略与名称约束。");
    }

    /**
     * 判断证书在链中的角色
     *
     * @param index 下标（0 为终端实体证书）
     * @param total 链长度
     * @param cert  证书
     * @return 角色描述
     */
    private static String roleOf(int index, int total, X509Certificate cert) {
        if (isSelfSigned(cert)) {
            return total == 1
                    ? "自签名证书（Leaf 与 Root 合一，只有自己信任自己）"
                    : "根 CA 证书（Root，自签名信任锚）";
        }
        if (index == 0) {
            return "终端实体证书（Leaf，签名者本人的证书）";
        }
        return "中间 CA 证书（Intermediate，连接根与终端）";
    }

    /**
     * 把 getVersion() 返回的数字翻译成可读名称
     *
     * @param version 版本号
     * @return 可读版本名
     */
    private static String versionName(int version) {
        switch (version) {
            case 1:
                return "X.509 v1（无扩展，PDF 签名场景基本不用）";
            case 2:
                return "X.509 v2";
            case 3:
                return "X.509 v3（带扩展，PDF 签名要求 v3）";
            default:
                return "未知版本 " + version;
        }
    }

    /**
     * 判断证书是否自签名：主题与颁发者相同，且能用自身公钥验通自身签名
     *
     * @param cert 证书
     * @return 是自签名返回 true
     */
    private static boolean isSelfSigned(X509Certificate cert) {
        if (!cert.getSubjectX500Principal().equals(cert.getIssuerX500Principal())) {
            return false;
        }
        try {
            cert.verify(cert.getPublicKey());
            return true;
        } catch (GeneralSecurityException e) {
            return false;
        }
    }

    /**
     * 描述公钥算法与密钥长度
     *
     * @param publicKey 公钥
     * @return 形如 "RSA 2048 位" 的描述
     */
    private static String keyDescription(PublicKey publicKey) {
        if (publicKey instanceof RSAPublicKey) {
            return "RSA " + ((RSAPublicKey) publicKey).getModulus().bitLength() + " 位";
        }
        if (publicKey instanceof ECPublicKey) {
            return "EC " + ((ECPublicKey) publicKey).getParams().getCurve().getField().getFieldSize()
                    + " 位（椭圆曲线）";
        }
        if (publicKey instanceof DSAPublicKey) {
            DSAParams params = ((DSAPublicKey) publicKey).getParams();
            return "DSA " + (params == null ? "参数未知" : params.getP().bitLength() + " 位");
        }
        return publicKey.getAlgorithm();
    }

    /**
     * 计算证书的 SHA-256 指纹（对整张证书的 DER 编码做摘要）
     *
     * @param cert 证书
     * @return 形如 AA:BB:CC… 的大写十六进制指纹
     * @throws GeneralSecurityException 摘要算法不可用或证书编码异常
     */
    private static String fingerprint(X509Certificate cert) throws GeneralSecurityException {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(cert.getEncoded());
        StringBuilder sb = new StringBuilder(digest.length * 3);
        for (int i = 0; i < digest.length; i++) {
            if (i > 0) {
                sb.append(':');
            }
            sb.append(String.format("%02X", digest[i]));
        }
        return sb.toString();
    }

    /**
     * 描述有效期状态：尚未生效 / 有效中 / 已过期
     *
     * @param cert 证书
     * @return 可读状态描述
     */
    private static String validityState(X509Certificate cert) {
        LocalDateTime now = LocalDateTime.now();
        LocalDateTime notBefore = toLocalDateTime(cert.getNotBefore());
        LocalDateTime notAfter = toLocalDateTime(cert.getNotAfter());
        if (now.isBefore(notBefore)) {
            return "尚未生效（还有 " + ChronoUnit.DAYS.between(now, notBefore) + " 天）";
        }
        if (now.isAfter(notAfter)) {
            return "已过期（已过期 " + ChronoUnit.DAYS.between(notAfter, now) + " 天）";
        }
        return "有效中（剩余 " + ChronoUnit.DAYS.between(now, notAfter) + " 天）";
    }

    /**
     * 把证书里的时间格式化为本地时间字符串
     *
     * @param date 证书中的时间
     * @return 形如 2026-12-08 10:00:00 的字符串
     */
    private static String format(Date date) {
        return toLocalDateTime(date).format(TIME_FORMAT);
    }

    /**
     * Date → LocalDateTime（使用系统默认时区）
     *
     * @param date 时间
     * @return 本地时间
     */
    private static LocalDateTime toLocalDateTime(Date date) {
        return LocalDateTime.ofInstant(date.toInstant(), ZoneId.systemDefault());
    }

    /**
     * 判断扩展是否为关键（critical）扩展
     *
     * @param cert 证书
     * @param oid  扩展 OID
     * @return "[关键]" 或 "[非关键]"
     */
    private static String criticalTag(X509Certificate cert, String oid) {
        Set<String> criticalOids = cert.getCriticalExtensionOIDs();
        return criticalOids != null && criticalOids.contains(oid) ? "[关键]" : "[非关键]";
    }

    /**
     * 扩展密钥用途 OID → 中文含义
     *
     * @param oid 扩展密钥用途 OID
     * @return 中文含义，未知时返回「其他用途」
     */
    private static String ekuName(String oid) {
        switch (oid) {
            case "1.3.6.1.5.5.7.3.1":
                return "TLS 服务端认证";
            case "1.3.6.1.5.5.7.3.2":
                return "TLS 客户端认证";
            case "1.3.6.1.5.5.7.3.3":
                return "代码签名";
            case "1.3.6.1.5.5.7.3.4":
                return "电子邮件保护";
            case "1.3.6.1.5.5.7.3.8":
                return "时间戳签发";
            case "1.3.6.1.5.5.7.3.9":
                return "OCSP 签名";
            case "1.2.840.113583.1.1.5":
                return "Adobe 可信文档签名（PDF 签名相关）";
            case "1.3.6.1.4.1.311.10.3.12":
                return "Microsoft 文档签名";
            default:
                return "其他用途";
        }
    }

    /**
     * 主体备用名类型数字 → 中文含义
     *
     * @param type 类型编号
     * @return 中文含义
     */
    private static String sanTypeName(Integer type) {
        if (type == null) {
            return "未知类型";
        }
        switch (type) {
            case 1:
                return "邮箱 rfc822Name";
            case 2:
                return "DNS 名称 dNSName";
            case 4:
                return "目录名 directoryName";
            case 6:
                return "URI";
            case 7:
                return "IP 地址 iPAddress";
            default:
                return "类型 " + type;
        }
    }

    /**
     * 字节数组转大写十六进制字符串
     *
     * @param data 字节数组
     * @return 十六进制字符串，null 返回「（无）」
     */
    private static String hex(byte[] data) {
        if (data == null) {
            return "（无）";
        }
        StringBuilder sb = new StringBuilder(data.length * 2);
        for (byte b : data) {
            sb.append(String.format("%02X", b));
        }
        return sb.toString();
    }

    /**
     * 超长字节数组的十六进制摘要输出（截断到 64 个字符，避免刷屏）
     *
     * @param data 字节数组
     * @return 截断后的十六进制字符串
     */
    private static String shortHex(byte[] data) {
        String full = hex(data);
        if (full.length() <= 64) {
            return full;
        }
        return full.substring(0, 64) + "...（共 " + data.length + " 字节）";
    }
}
