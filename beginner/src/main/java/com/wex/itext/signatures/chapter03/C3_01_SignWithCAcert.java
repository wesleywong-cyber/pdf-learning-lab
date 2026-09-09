package com.wex.itext.signatures.chapter03;

import com.itextpdf.kernel.crypto.DigestAlgorithms;
import com.itextpdf.kernel.geom.Rectangle;
import com.itextpdf.kernel.pdf.PdfReader;
import com.itextpdf.kernel.pdf.StampingProperties;
import com.itextpdf.signatures.BouncyCastleDigest;
import com.itextpdf.signatures.ICrlClient;
import com.itextpdf.signatures.IExternalDigest;
import com.itextpdf.signatures.IExternalSignature;
import com.itextpdf.signatures.IOcspClient;
import com.itextpdf.signatures.ITSAClient;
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
import java.util.Collection;
import java.util.Properties;

import com.wex.itext.signatures.ClasspathUtil;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/**
 * 演示使用 CA（证书颁发机构）签发的证书对 PDF 进行签名。
 *
 * 与第2章使用自签名证书不同，本示例加载由 CA 签发的证书链（PKCS#12），
 * 证书链中包含完整的信任路径：终端实体证书 → 中间CA证书 → 根CA证书。
 * 这使得签名者身份可被第三方通过信任链验证，具备法律效力和不可否认性。
 *
 * 核心要点：
 * 1. 从 PKCS#12 密钥库中加载 CA 签发的证书链和私钥
 * 2. 将完整证书链（chain）传入 signDetached，嵌入 PDF 签名
 * 3. 签名流程与自签名证书一致，区别在于证书来源和信任链的完整性
 */
public class C3_01_SignWithCAcert {
    public static final String DEST = "temp/signatures/chapter03/";

    public static final String SRC = "pdfs/hello.pdf";

    public static final String[] RESULT_FILES = new String[] {
            "hello_cacert.pdf"
    };

    public void sign(String src, String dest, Certificate[] chain, PrivateKey pk,
            String digestAlgorithm, String provider, PdfSigner.CryptoStandard subfilter,
            String reason, String location, Collection<ICrlClient> crlList,
            IOcspClient ocspClient, ITSAClient tsaClient, int estimatedSize)
            throws GeneralSecurityException, IOException {
        PdfReader reader = new PdfReader(src);
        PdfSigner signer = new PdfSigner(reader, new FileOutputStream(dest), new StampingProperties());

        // Create the signature appearance
        Rectangle rect = new Rectangle(36, 648, 200, 100);
        SignerProperties signerProperties = new SignerProperties()
                .setFieldName("sig")
                .setReason(reason)
                .setLocation(location)
                // Specify if the appearance before field is signed will be used
                // as a background for the signed field. The "false" value is the default value.
                .setPageRect(rect)
                .setPageNumber(1);
        signer.setSignerProperties(signerProperties);
        signer.getSignatureField().setReuseAppearance(false);

        IExternalSignature pks = new PrivateKeySignature(pk, digestAlgorithm, provider);
        IExternalDigest digest = new BouncyCastleDigest();

        // 使用私钥和证书链进行签名，chain 包含从终端实体到 CA 根的完整信任路径
        signer.signDetached(digest, pks, chain, crlList, ocspClient, tsaClient, estimatedSize, subfilter);
    }

    public static void main(String[] args) throws IOException, GeneralSecurityException {
        File file = new File(DEST);
        file.mkdirs();

        Properties properties = new Properties();

        /* This properties file should contain a CAcert certificate that belongs to the user,
         * according to the original sample purpose. However right now it contains a simple
         * self-signed certificate in p12 format, which serves as a stub.
         */
        properties.load(new FileInputStream(ClasspathUtil.getResourcePath("encryption/signkey.properties")));

        // Get path to the p12 file
        String path = properties.getProperty("PRIVATE");

        // Get a password
        char[] pass = properties.getProperty("PASSWORD").toCharArray();

        BouncyCastleProvider provider = new BouncyCastleProvider();
        Security.addProvider(provider);

        // 从 PKCS#12 密钥库加载 CA 签发的证书链（区别于第2章的自签名证书）
        KeyStore ks = KeyStore.getInstance("pkcs12", provider.getName());
        ks.load(new FileInputStream(ClasspathUtil.getResourcePath(path)), pass);
        String alias = ks.aliases().nextElement();
        // 私钥用于生成签名，证书链用于验证签名者身份
        PrivateKey pk = (PrivateKey) ks.getKey(alias, pass);
        Certificate[] chain = ks.getCertificateChain(alias);

        new C3_01_SignWithCAcert().sign(SRC, DEST + RESULT_FILES[0], chain, pk,
                DigestAlgorithms.SHA256, provider.getName(), PdfSigner.CryptoStandard.CMS,
                "Test", "Ghent", null, null, null, 0);
    }
}
