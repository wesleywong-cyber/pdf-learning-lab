package com.wex.itext.signatures.chapter03;

import com.itextpdf.signatures.CertificateUtil;

import com.wex.itext.signatures.ClasspathUtil;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

import java.io.FileInputStream;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.Security;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.Properties;

/**
 * 第3章第8节：从证书中读取 TSA（时间戳权威）服务地址
 * <p>
 * 本示例遍历 PKCS#12 密钥库中的证书链，逐张查询证书里是否声明了 TSA 服务地址
 * （TSA URL），用来回答签名场景里绕不开的一个问题：证书过期之后，签名还算数吗？
 * <p>
 * 前置知识（TSA 与可信时间戳）：
 * <ul>
 *   <li><b>为什么需要时间戳</b>：数字签名只证明「内容由某把私钥签过」，它<b>本身不带时间</b>。
 *       验签方只能用「PDF 里写的签名时间」（可被签名者随意填写）或「当前系统时间」判断。
 *       一旦签名证书过期或被吊销，就会陷入两难：文档是证书有效期内签的，还是过期后伪造的？
 *       可信时间戳正是用来锁定「这个签名在某个确定时刻已经存在」</li>
 *   <li><b>TSA</b>（Time Stamping Authority，时间戳权威）：受信任的第三方服务，
 *       按 RFC 3161 协议为「数据的哈希」签发时间戳令牌（TimeStampToken）。
 *       它在令牌里用自己的私钥签名，而这个 TSA 本身也由 CA 签发的证书背书</li>
 *   <li><b>TSA URL</b>：TSA 服务的 HTTP(S) 端点，如 {@code http://timestamp.digicert.com}。
 *       iText 用 {@code new TSAClientBouncyCastle(tsaUrl)} 构造时间戳客户端，
 *       再作为 {@code tsaClient} 参数传给 {@code signDetached}；签名时就会自动向它
 *       请求令牌，并写入 CMS 的无签名属性（unsigned attributes）——注意它不在签名保护范围内，
 *       属于「旁证」，因此才需要 TSA 自己的签名来保证可信</li>
 *   <li><b>地址到底写在证书哪里</b>：按 RFC 3161，TSA 自己的证书可以通过
 *       SIA（Subject Information Access，主体信息访问，OID 1.3.6.1.5.5.7.1.11）扩展
 *       公布服务地址，其中 accessMethod 必须为 id-ad-timeStamping（1.3.6.1.5.5.7.48.3）。
 *       注意是 SIA（描述「主体自己能提供什么服务」），而不是 AIA（描述「上级签发者在哪」）</li>
 *   <li><b>TSA 证书的特征</b>：扩展密钥用途必须是 id-kp-timeStamping（1.3.6.1.5.5.7.3.8）
 *       且标记为关键；这种证书只能用来签发时间戳，不能用来给文档签名</li>
 * </ul>
 * <p>
 * 现实提示：普通签名证书链里通常不会出现 TSA 地址，所以本示例大概率输出「未声明 TSA 服务地址」。
 * 生产环境中 TSA URL 一般由时间戳服务商直接提供，写进配置即可，不必从证书里挖。
 */
public class C3_08_GetTsaUrl {

    /**
     * 主方法：加载密钥库，遍历证书链查找 TSA 服务地址
     * <p>
     * 执行流程：
     * <ol>
     *   <li>读取 key.properties，取得 p12 路径与访问口令</li>
     *   <li>注册 Bouncy Castle 安全提供者</li>
     *   <li>以 PKCS#12 类型打开密钥库，取出别名对应的证书链</li>
     *   <li>逐张证书调用 {@code getTSAURL}，有地址就打印，没有就明确标注</li>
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
        properties.load(new FileInputStream(ClasspathUtil.getResourcePath("encryption/key.properties")));
        String path = properties.getProperty("PRIVATE");
        char[] pass = properties.getProperty("PASSWORD").toCharArray();

        // 注册 Bouncy Castle 为安全提供者，使 JDK 能使用 BC 提供的密码学算法
        BouncyCastleProvider provider = new BouncyCastleProvider();
        Security.addProvider(provider);
        // 以 PKCS#12 类型打开密钥库（用口令解密 + 校验 MAC），取出身份条目对应的证书链
        KeyStore ks = KeyStore.getInstance("pkcs12", provider.getName());
        ks.load(new FileInputStream(ClasspathUtil.getResourcePath(path)), pass);
        String alias = ks.aliases().nextElement();
        Certificate[] chain = ks.getCertificateChain(alias);

        // 逐张扫描证书链：TSA 地址挂在「TSA 自己的证书」上，
        // 遍历是为了确认链里恰好有没有这样一张带 SIA 的证书
        for (int i = 0; i < chain.length; i++) {
            X509Certificate cert = (X509Certificate) chain[i];
            // 打印证书主题，便于看出这一张是签名者的证书，还是某个中间 CA
            System.out.printf("[%s] %s%n", i, cert.getSubjectX500Principal());
            // 从 SIA 扩展中查找 id-ad-timeStamping 访问描述，返回服务 URL；
            // 证书未声明时返回 null（普通签名证书都属于这种情况）
            String tsaUrl = CertificateUtil.getTSAURL(cert);
            if (tsaUrl == null) {
                System.out.println("  → 该证书未声明 TSA 服务地址（无 SIA 时间戳访问描述）");
            } else {
                System.out.println("  → " + tsaUrl);
            }
        }
    }
}
