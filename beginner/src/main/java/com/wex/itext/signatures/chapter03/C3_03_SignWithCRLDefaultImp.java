package com.wex.itext.signatures.chapter03;

// iText 核心类：摘要算法常量、矩形区域、PDF 读取与覆盖写入（Stamping）
import com.itextpdf.kernel.crypto.DigestAlgorithms;
import com.itextpdf.kernel.geom.Rectangle;
import com.itextpdf.kernel.pdf.PdfReader;
import com.itextpdf.kernel.pdf.StampingProperties;
// iText 签名相关类：
// CrlClientOnline —— CRL 客户端的默认实现，负责从证书的 CRLDP 地址在线下载 CRL
// ICrlClient      —— CRL 客户端接口，签名时以集合形式传入，可挂多个实现
// IOcspClient / ITSAClient —— OCSP 客户端与时间戳客户端，本示例都不使用（传 null）
import com.itextpdf.signatures.BouncyCastleDigest;
import com.itextpdf.signatures.CrlClientOnline;
import com.itextpdf.signatures.ICrlClient;
import com.itextpdf.signatures.IExternalDigest;
import com.itextpdf.signatures.IExternalSignature;
import com.itextpdf.signatures.IOcspClient;
import com.itextpdf.signatures.ITSAClient;
import com.itextpdf.signatures.PdfSigner;
import com.itextpdf.signatures.PrivateKeySignature;
import com.itextpdf.signatures.SignerProperties;

// Java 标准库：文件与 IO 流
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
// 安全相关：密钥库、私钥、安全提供者注册、证书
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Security;
import java.security.cert.Certificate;
// 集合与配置：CRL 客户端需要以 List/Collection 形式传递
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Properties;

// 项目工具：把 classpath 相对路径解析为文件系统绝对路径
import com.wex.itext.signatures.ClasspathUtil;
// Bouncy Castle：第三方安全提供者，补齐 JDK 未内置的密码学算法
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/**
 * 第3章第3节：在签名中嵌入 CRL——CRL 默认实现（CRL Default Implementation）
 * <p>
 * 与第1节相比，代码只多了一处：签名时额外传入一个 CRL 客户端（{@link ICrlClient}），
 * 于是 iText 在签名过程中会去证书的 CRL 分发点下载 CRL（Certificate Revocation List，
 * 证书吊销列表），并把它<b>编码进签名本身</b>。
 * <p>
 * 为什么"签名"和"吊销检查"必须绑在一起：
 * <ul>
 *   <li>证书有有效期（通常 1~3 年），但私钥可能今天就泄露、域名今天就易主。
 *       CA 无法把已经发出去的证书收回来，只能把它"宣告作废"——这就是吊销（Revocation）</li>
 *   <li>所以"签名是否有效"要回答两个问题：① 文档内容有没有被改动（摘要比对）
 *       ② 签名当时这张证书是否已被吊销（走 CRL 或 OCSP 查询）</li>
 *   <li>如果只在验签那一刻临时联网去查，那么几年后 CA 停服、证书过期、CRL 被清理，
 *       这份签名就会退化成"无法确定有效性"。把 CRL 与签名一起存档，验签方离线也能判断，
 *       这才满足长期验证（LTV，Long-Term Validation）的前提</li>
 * </ul>
 * <p>
 * 前置知识（CRL）：
 * <ul>
 *   <li><b>CRL 是什么</b>：CA 周期性签发的"作废证书清单"。一张 CRL 覆盖该 CA
 *       签发的全部证书，条目里记录被吊销证书的序列号与吊销时间/原因</li>
 *   <li><b>地址从哪来</b>：CA 在签发证书时，已把"本 CA 的 CRL 下载地址"写入证书的
 *       CRL 分发点（CRL Distribution Points，OID 2.5.29.31，即 CRLDP）扩展。
 *       第2节的 {@code CertificateUtil.getCRLURLs()} 读的就是这个扩展</li>
 *   <li><b>与另外两条线的关系</b>：CRL（全量列表，可离线比对、有发布延迟）与
 *       OCSP（在线单条查询，实时但要求联网）解决"证书有没有被吊销"；
 *       TSA（第8节）解决"签名发生在什么时间"。三者共同支撑长期验证</li>
 * </ul>
 * <p>
 * 核心要点：
 * <ol>
 *   <li>{@link CrlClientOnline} 是 iText 提供的<b>默认</b> CRL 客户端实现。无参构造即
 *       "自动模式"：iText 会遍历证书链，对每张证书读取 CRLDP 里的地址并下载对应 CRL</li>
 *   <li>它本身不生产 CRL，只是"按地址取货"。取不到时返回 {@code null} 或空集合，
 *       <b>不会让签名失败</b>——吊销信息缺失与签名无效是两件事</li>
 *   <li>CMS 模式下，CRL 字节被写入签名的 {@code adbe-revocationInfoArchival} 属性
 *       （Adobe 定义的吊销信息归档结构）；若换成 CAdES 模式，则写入标准的
 *       {@code id-aa-ets-revocationValues} 属性</li>
 * </ol>
 * <p>
 * 现实提示（运行前必读）：
 * <ul>
 *   <li>本例的 p12（key.properties 指向的 certificate.p12）是本地自签名证书占位，
 *       本身没有 CRLDP，也没有可访问的 CRL 服务。运行时 iText 找不到 CRL，
 *       签名依然成功，只是 PDF 里不带吊销信息。这不是缺陷，而正好实证了
 *       "CRL 缺失不阻断签名"</li>
 *   <li>换成真实 CA 签发的证书后，这一步会真的发起 HTTP 请求，耗时取决于 CA 的响应；
 *       企业内网需留意代理与超时。旧的 {@code setConnectionTimeout} 已废弃，
 *       应通过 {@code withResourceRetriever(...)} 注入自定义资源检索器来控制超时</li>
 * </ul>
 */
public class C3_03_SignWithCRLDefaultImp {
    /** 签名结果的输出目录（位于 target 下，执行 mvn clean 时会被清除） */
    public static final String DEST = "./target/signatures/chapter03/";

    /**
     * 待签名的源 PDF 文件。
     * <p>
     * 注意：这里是<b>文件系统相对路径</b>（相对 JVM 工作目录），且本仓库中 hello.pdf 实际位于
     * {@code src/main/resources/pdfs/}，{@code src/test/resources/pdfs/} 下并不存在，
     * 直接运行会因找不到文件而报错。稳妥写法是改为
     * {@code new PdfReader(ClasspathUtil.getResourcePath("pdfs/hello.pdf"))}，
     * 即按注释规范第六节通过 classpath 加载资源
     */
    public static final String SRC = "./src/test/resources/pdfs/hello.pdf";

    /** 签名后生成的结果文件名数组（本示例仅一种配置：带 CRL 的 CA 证书签名） */
    public static final String[] RESULT_FILES = new String[] {
            "hello_cacert_crl_imp.pdf"
    };

    /**
     * 主方法：加载证书与私钥，注册"自动下载 CRL"的客户端，然后完成签名
     * <p>
     * 执行流程：
     * <ol>
     *   <li>确保输出目录存在</li>
     *   <li>读取 key.properties，取得 p12 密钥库路径与访问口令</li>
     *   <li>注册 Bouncy Castle 提供者，以 PKCS#12 方式打开密钥库，取出私钥与证书链</li>
     *   <li>构造 CRL 客户端集合，放入默认实现 {@link CrlClientOnline}</li>
     *   <li>调用 {@link #sign}，把该集合传入签名流程</li>
     * </ol>
     *
     * @param args 命令行参数（本示例未使用）
     * @throws IOException              文件读写异常
     * @throws GeneralSecurityException 密码学操作异常（密钥无效、算法不可用等）
     */
    public static void main(String[] args) throws IOException, GeneralSecurityException {
        // 1. 确保输出目录存在（mkdirs 会连同不存在的父目录一起创建）
        File file = new File(DEST);
        file.mkdirs();

        Properties properties = new Properties();

        // 2. 读取配置。key.properties 中 PRIVATE 为 p12 路径、PASSWORD 为访问口令；
        //    它另外还有 PUBLIC/ROOTCERT 两项（导出证书、根证书），本示例用不到。
        //    配置文件本身走 classpath 加载，因此换 IDE 或工作目录也不会失效
        properties.load(new FileInputStream(ClasspathUtil.getResourcePath("encryption/key.properties")));
        String path = properties.getProperty("PRIVATE");
        char[] pass = properties.getProperty("PASSWORD").toCharArray();

        // 3. 注册 Bouncy Castle 提供者，并用它打开 PKCS#12 密钥库；
        //    PKCS#12 有两个口令：storepass（保护整个文件）与 keypass（保护私钥条目），此处复用同一个值
        BouncyCastleProvider provider = new BouncyCastleProvider();
        Security.addProvider(provider);
        KeyStore ks = KeyStore.getInstance("pkcs12", provider.getName());
        // 注意：这里直接用 path 构造 FileInputStream，是相对工作目录的文件系统路径；
        // 按注释规范第六节应写成 ClasspathUtil.getResourcePath(path)，否则换运行位置会找不到文件
        ks.load(new FileInputStream(ClasspathUtil.getResourcePath(path)), pass);
        String alias = ks.aliases().nextElement();
        PrivateKey pk = (PrivateKey) ks.getKey(alias, pass);
        // 证书链顺序为 终端实体证书 → 中间 CA →（可选）根 CA，与 CMS 中存放的顺序一致
        Certificate[] chain = ks.getCertificateChain(alias);

        // 4. 为什么用集合而不是单个客户端：一次签名可以同时挂多个 CRL 客户端，
        //    例如链上存在多个 CA、或"在线下载 + 本地离线 CRL 文件"混用，
        //    iText 会依次调用每个客户端并把拿到的 CRL 全部并入签名
        List<ICrlClient> crlList = new ArrayList<ICrlClient>();

        // 放入默认实现：无参构造表示"地址由证书自己提供"——
        // 由 iText 从证书的 CRLDP 扩展中取出 URL 再去下载，无需手工传地址
        crlList.add(new CrlClientOnline());

        // 5. 执行签名：SHA-256 摘要 + BouncyCastle 提供者 + CMS 签名格式，
        //    crlList 传入刚构造的集合；ocspClient 与 tsaClient 均为 null（本例不做 OCSP 查询、不加时间戳）；
        //    estimatedSize 传 0 表示由 iText 按证书链与 CRL 的实际体积自动估算签名容器大小
        new C3_03_SignWithCRLDefaultImp().sign(SRC, DEST + RESULT_FILES[0], chain, pk, DigestAlgorithms.SHA256,
                provider.getName(), PdfSigner.CryptoStandard.CMS, "Test", "Ghent",
                crlList, null, null, 0);
    }

    /**
     * 对 PDF 文档执行数字签名的核心方法（相比第1节，多传了 CRL 客户端集合）
     * <p>
     * 签名流程：
     * <ol>
     *   <li>用 {@link PdfReader} 读取源 PDF</li>
     *   <li>创建 {@link PdfSigner}，以覆盖写入（Stamping）模式准备签名</li>
     *   <li>设置签名外观矩形与签名字段元信息（原因、地点、字段名）</li>
     *   <li>创建外部签名器（{@link PrivateKeySignature}）与摘要计算器（{@link BouncyCastleDigest}）</li>
     *   <li>调用 {@code signDetached} 执行分离式签名，期间由 CRL 客户端补齐吊销信息</li>
     * </ol>
     *
     * @param src             源 PDF 文件路径
     * @param dest            签名后 PDF 的输出路径
     * @param chain           证书链，顺序为 终端实体证书 → 中间 CA →（可选）根 CA；
     *                        验签方靠它补齐信任路径，缺中间证书会导致签名不可信
     * @param pk              私钥，用于生成数字签名（唯一能代表"签名者本人"的凭据）
     * @param digestAlgorithm 摘要算法，如 {@link DigestAlgorithms#SHA256}
     * @param provider        安全提供者名称（Bouncy Castle 的 "BC"）
     * @param subfilter       签名标准：{@code CMS}（adbe.pkcs7.detached）或 {@code CAdES}
     * @param reason          签名原因，写入签名字典供阅读器显示
     * @param location        签名地点，写入签名字典供阅读器显示
     * @param crlList         CRL 客户端集合，用于收集证书的吊销信息并嵌入签名；
     *                        传 {@code null} 或空集合表示不做吊销检查（第1节就是那样）
     * @param ocspClient      OCSP 客户端，可提供比 CRL 更实时的吊销查询；本示例传 {@code null}
     * @param tsaClient       TSA 客户端，用于给签名加可信时间戳；本示例传 {@code null}
     * @param estimatedSize   签名容器预留字节数；0 表示由 iText 自动估算
     * @throws GeneralSecurityException 密码学操作异常
     * @throws IOException              文件读写异常
     */
    public void sign(String src, String dest, Certificate[] chain, PrivateKey pk,
            String digestAlgorithm, String provider, PdfSigner.CryptoStandard subfilter,
            String reason, String location, Collection<ICrlClient> crlList,
            IOcspClient ocspClient, ITSAClient tsaClient, int estimatedSize)
            throws GeneralSecurityException, IOException {
        PdfReader reader = new PdfReader(src);
        // StampingProperties 表示"覆盖写入"模式：不重排原有内容，只在文件尾部追加签名字段与字典变更，
        // 因此原有内容（以及之前的签名，若使用追加模式）得以保留
        PdfSigner signer = new PdfSigner(reader, new FileOutputStream(dest), new StampingProperties());

        // 第一步：定义签名在页面上的可见外观区域与签名元信息
        // Rectangle 参数依次为：左下角 x、左下角 y、宽度、高度，单位为 PDF 点（1 点 ≈ 1/72 英寸）
        Rectangle rect = new Rectangle(36, 648, 200, 100);
        // setFieldName("sig")：若文档里没有名为 sig 的签名字段，iText 会新建一个再签，
        // 这也是"创建空签名字段"与"直接签名"的统一入口
        SignerProperties signerProperties = new SignerProperties()
                .setReason(reason)
                .setLocation(location)
                .setPageRect(rect)
                .setPageNumber(1)
                .setFieldName("sig");
        signer.setSignerProperties(signerProperties);

        // 第二步：外部签名器负责"用私钥对摘要值签名"，外部摘要器负责"算哈希"；
        // 拆成两个接口是为了能对接 HSM、USB Key、云签名服务等不暴露私钥的实现
        IExternalSignature pks = new PrivateKeySignature(pk, digestAlgorithm, provider);
        IExternalDigest digest = new BouncyCastleDigest();

        // 第三步：分离式签名（Detached Mode），即签名值独立于文档内容存在，通过 ByteRange 覆盖全文
        // 传入 crlList 后，iText 组装 CMS 时会对证书链上的证书逐一调用
        // ICrlClient.getEncoded(cert, null)：客户端自己决定去哪下载（本例即读取 CRLDP 地址），
        // 拿到的 CRL 字节随后写入签名的 adbe-revocationInfoArchival 属性；
        // 注意它是"尽力而为"——下载失败只是不带吊销信息，不会让签名抛异常
        signer.signDetached(digest, pks, chain, crlList, ocspClient, tsaClient, estimatedSize, subfilter);
    }
}
