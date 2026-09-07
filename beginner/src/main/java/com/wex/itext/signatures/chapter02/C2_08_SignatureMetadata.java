package com.wex.itext.signatures.chapter02;

import com.itextpdf.kernel.crypto.DigestAlgorithms;
import com.itextpdf.kernel.pdf.PdfName;
import com.itextpdf.kernel.pdf.PdfReader;
import com.itextpdf.kernel.pdf.PdfString;
import com.itextpdf.kernel.pdf.StampingProperties;
import com.itextpdf.signatures.BouncyCastleDigest;
import com.itextpdf.signatures.IExternalDigest;
import com.itextpdf.signatures.PdfSignature;
import com.itextpdf.signatures.PdfSigner;
import com.itextpdf.signatures.PrivateKeySignature;
import com.itextpdf.signatures.SignerProperties;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Security;
import java.security.cert.Certificate;

import com.wex.itext.signatures.ClasspathUtil;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

public class C2_08_SignatureMetadata {
    /** 签名后 PDF 文件的输出目录 */
    public static final String DEST = "temp/signatures/chapter02/";
    /** Classpath 资源路径：PKCS#12 密钥库（相对于 src/main/resources） */
    public static final String KEYSTORE = "encryption/certificate.p12";
    /** 源 PDF 文件的路径（相对于 src/main/resources） */
    public static final String SRC = "pdfs/hello_to_sign.pdf";

    /** 密钥库的访问密码 */
    public static final char[] PASSWORD = "testpassphrase".toCharArray();

    /** 签名完成后生成的结果文件名列表 */
    public static final String[] RESULT_FILES = new String[] {
            "field_metadata.pdf"
    };

    public void sign(String src, String name, String dest, Certificate[] chain, PrivateKey pk,
            String digestAlgorithm, String provider, PdfSigner.CryptoStandard subfilter,
            String reason, String location, String contact, final String fullName)
            throws GeneralSecurityException, IOException {
        PdfReader reader = new PdfReader(src);
        PdfSigner signer = new PdfSigner(reader, new FileOutputStream(dest), new StampingProperties());

        // 创建签名外观（对应文档中已有签名字段的可视化呈现）
        SignerProperties signerProps = new SignerProperties()
            .setReason(reason)
            .setLocation(location)
            .setContact(contact);

        // 设置签名字段名称，需与文档中预先存在的签名字段名称一致
        signerProps.setFieldName(name);

        signer.setSignerProperties(signerProps);

        // 设置签名事件回调，允许在签名完成前自定义修改签名字典
        signer.setSignatureEvent(
                new PdfSigner.ISignatureEvent() {
                    @Override
                    public void getSignatureDictionary(PdfSignature sig) {
                        // 向签名字典中写入自定义的 /Name 字段（签名者显示名称）
                        sig.put(PdfName.Name, new PdfString(fullName));
                    }
                }
        );

        // 使用私钥创建签名对象，指定摘要算法和安全提供者
        PrivateKeySignature pks = new PrivateKeySignature(pk, digestAlgorithm, provider);
        // 创建 Bouncy Castle 摘要器，用于计算文档的数据摘要
        IExternalDigest digest = new BouncyCastleDigest();

        // 执行分离式签名（detached），生成 CMS 格式的签名数据嵌入 PDF
        signer.signDetached(digest, pks, chain, null, null, null, 0, subfilter);
    }

    public static void main(String[] args) throws IOException, GeneralSecurityException {
        File file = new File(DEST);
        file.mkdirs();

        // 注册 Bouncy Castle 加密提供者
        BouncyCastleProvider provider = new BouncyCastleProvider();
        Security.addProvider(provider);
        // 加载 PKCS#12 格式的密钥库
        KeyStore ks = KeyStore.getInstance("pkcs12", provider.getName());
        ks.load(new FileInputStream(ClasspathUtil.getResourcePath(KEYSTORE)), PASSWORD);
        // 获取密钥库中的第一个别名
        String alias = ks.aliases().nextElement();
        // 从密钥库中提取私钥和证书链
        PrivateKey pk = (PrivateKey) ks.getKey(alias, PASSWORD);
        Certificate[] chain = ks.getCertificateChain(alias);

        C2_08_SignatureMetadata app = new C2_08_SignatureMetadata();
        app.sign(SRC, "Signature1", DEST + RESULT_FILES[0], chain, pk, DigestAlgorithms.SHA256,
                provider.getName(), PdfSigner.CryptoStandard.CMS, "Test metadata",
                "Ghent", "555 123 456", "Wesley L. Specimen");
    }
}
