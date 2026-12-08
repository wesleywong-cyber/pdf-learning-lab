package com.wex.itext.signatures.chapter03;

// iText 工具类：读取证书扩展里的 OCSP 地址
import com.itextpdf.signatures.CertificateUtil;

// 项目工具：把 classpath 相对路径解析为文件系统绝对路径
import com.wex.itext.signatures.ClasspathUtil;
// Bouncy Castle：第三方安全提供者，用于解析 PKCS#12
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
 * 第3章第6节：从证书中读取 OCSP 服务地址
 * <p>
 * OCSP（Online Certificate Status Protocol，在线证书状态协议）用一次 HTTP 请求
 * 就能查清一张证书是否被吊销，比下载整份 CRL 更实时、更轻量。
 * <p>
 * 地址来源：证书的 AIA（Authority Information Access，1.3.6.1.5.5.7.1.1）扩展中，
 * accessMethod 为 id-ad-ocsp（1.3.6.1.5.5.7.48.1）的那条记录。
 * 注意是 AIA（描述“签发者在哪”），而不是 SIA（描述“主体自己能提供什么服务”）。
 * <p>
 * 输出为空说明证书没声明 OCSP 地址，这很常见，此时只能退回 CRL 方式查吊销（第3~5节）。
 */
public class C3_06_GetOcspUrl {

    /**
     * 主方法：加载密钥库，逐张打印证书主体与 OCSP 地址
     *
     * @param args 命令行参数（未使用）
     */
    public static void main(String[] args) throws IOException, GeneralSecurityException {
        Properties properties = new Properties();

        // 读取配置：PRIVATE 为 p12 的 classpath 路径，PASSWORD 为访问口令
        properties.load(new FileInputStream(ClasspathUtil.getResourcePath("encryption/key.properties")));
        String path = properties.getProperty("PRIVATE");
        char[] pass = properties.getProperty("PASSWORD").toCharArray();

        // 注册 Bouncy Castle，并用它打开 PKCS#12 密钥库
        BouncyCastleProvider provider = new BouncyCastleProvider();
        Security.addProvider(provider);
        KeyStore ks = KeyStore.getInstance("pkcs12", provider.getName());
        ks.load(new FileInputStream(ClasspathUtil.getResourcePath(path)), pass);
        String alias = ks.aliases().nextElement();
        Certificate[] chain = ks.getCertificateChain(alias);

        // 逐张检查：一般只有叶证书和中间证书带 AIA，根证书是自签名的，通常不带
        for (int i = 0; i < chain.length; i++) {
            X509Certificate cert = (X509Certificate) chain[i];
            System.out.printf("[%s] %s%n", i, cert.getSubjectX500Principal());
            String ocspUrl = CertificateUtil.getOCSPURL(cert);
            System.out.println(ocspUrl == null ? "  → 未声明 OCSP 地址" : "  → " + ocspUrl);
        }
    }
}
