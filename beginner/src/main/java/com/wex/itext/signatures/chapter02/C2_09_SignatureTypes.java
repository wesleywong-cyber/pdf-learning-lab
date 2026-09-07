package com.wex.itext.signatures.chapter02;

import com.itextpdf.kernel.crypto.DigestAlgorithms;
import com.itextpdf.kernel.geom.Rectangle;
import com.itextpdf.kernel.pdf.PdfDocument;
import com.itextpdf.kernel.pdf.PdfName;
import com.itextpdf.kernel.pdf.PdfPage;
import com.itextpdf.kernel.pdf.PdfReader;
import com.itextpdf.kernel.pdf.PdfString;
import com.itextpdf.kernel.pdf.PdfWriter;
import com.itextpdf.kernel.pdf.StampingProperties;
import com.itextpdf.kernel.pdf.annot.PdfAnnotation;
import com.itextpdf.kernel.pdf.annot.PdfTextAnnotation;
import com.itextpdf.layout.Canvas;
import com.itextpdf.layout.properties.TextAlignment;
import com.itextpdf.signatures.AccessPermissions;
import com.itextpdf.signatures.BouncyCastleDigest;
import com.itextpdf.signatures.IExternalDigest;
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

public class C2_09_SignatureTypes {
    /** 签名后 PDF 文件的输出目录 */
    public static final String DEST = "temp/signatures/chapter02/";

    /** Classpath 资源路径：PKCS#12 密钥库（相对于 src/main/resources） */
    public static final String KEYSTORE = "encryption/certificate.p12";
    /** 源 PDF 文件的路径（相对于 src/main/resources） */
    public static final String SRC = "pdfs/hello.pdf";

    /** 密钥库的访问密码 */
    public static final char[] PASSWORD = "testpassphrase".toCharArray();

    /** 签名完成后生成的结果文件名列表，按四组权限级别 × 多种后续操作排列 */
    public static final String[] RESULT_FILES = new String[] {
            "hello_level_1.pdf", "hello_level_2.pdf",
            "hello_level_3.pdf", "hello_level_4.pdf",
            "hello_level_1_annotated.pdf", "hello_level_2_annotated.pdf",
            "hello_level_3_annotated.pdf", "hello_level_4_annotated.pdf",
            "hello_level_1_annotated_wrong.pdf", "hello_level_1_text.pdf",
            "hello_level_1_double.pdf", "hello_level_2_double.pdf",
            "hello_level_3_double.pdf", "hello_level_4_double.pdf",
    };

    public void sign(String src, String dest, Certificate[] chain, PrivateKey pk, String digestAlgorithm,
            String provider, PdfSigner.CryptoStandard subfilter, AccessPermissions certificationLevel,
            String reason, String location)
            throws GeneralSecurityException, IOException {
        PdfReader reader = new PdfReader(src);
        PdfSigner signer = new PdfSigner(reader, new FileOutputStream(dest), new StampingProperties());

        // 创建签名外观，设置签名原因和位置信息
        SignerProperties signerProperties = new SignerProperties()
            .setReason(reason)
            .setLocation(location);

        // 定义签名字段在页面上的矩形区域 (x, y, width, height)
        Rectangle rect = new Rectangle(36, 648, 200, 100);
        signerProperties.setPageRect(rect)
                .setPageNumber(1)
                .setFieldName("sig");

        // 设置文档的认证级别，决定签名后是否允许修改文档内容
        signerProperties.setCertificationLevel(certificationLevel);

        signer.setSignerProperties(signerProperties);

        // 使用私钥创建签名对象，指定摘要算法和安全提供者
        PrivateKeySignature pks = new PrivateKeySignature(pk, digestAlgorithm, provider);
        // 创建 Bouncy Castle 摘要器，用于计算文档的数据摘要
        IExternalDigest digest = new BouncyCastleDigest();

        // 执行分离式签名（detached），生成 CMS 格式的签名数据嵌入 PDF
        signer.signDetached(digest, pks, chain, null, null, null, 0, subfilter);
    }

    /**
     * 在已签名的 PDF 上追加文本内容（使用追加模式，不会破坏原有签名）
     */
    public void addText(String src, String dest) throws IOException {
        PdfReader reader = new PdfReader(src);
        // 以追加模式打开 PDF，确保不修改已有内容流，从而保持签名的完整性
        PdfDocument pdfDoc = new PdfDocument(reader, new PdfWriter(dest), new StampingProperties().useAppendMode());
        PdfPage firstPage = pdfDoc.getFirstPage();

        // 在页面指定位置绘制 "TOP SECRET" 文本
        new Canvas(firstPage, firstPage.getPageSize()).showTextAligned("TOP SECRET", 36, 820,
                TextAlignment.LEFT);

        pdfDoc.close();
    }

    /**
     * 在已签名的 PDF 上添加文本注释（使用追加模式，不会破坏原有签名）
     */
    public void addAnnotation(String src, String dest) throws IOException {
        PdfReader reader = new PdfReader(src);
        // 以追加模式打开 PDF，新增内容追加到文件末尾，不影响已签名的数据范围
        PdfDocument pdfDoc = new PdfDocument(reader, new PdfWriter(dest), new StampingProperties().useAppendMode());

        // 创建文本注释（便利贴），设置位置、图标、标题和内容
        PdfAnnotation comment = new PdfTextAnnotation(new Rectangle(200, 800, 50, 20))
                .setOpen(true)
                .setIconName(new PdfName("Comment"))
                .setTitle(new PdfString("Finally Signed!"))
                .setContents("Bruno Specimen has finally signed the document");
        pdfDoc.getFirstPage().addAnnotation(comment);

        pdfDoc.close();
    }

    /**
     * 错误示范：未使用追加模式直接修改 PDF，这会破坏已有签名的完整性
     */
    public void addWrongAnnotation(String src, String dest) throws IOException {
        PdfReader reader = new PdfReader(src);
        // 未使用 useAppendMode()，直接覆写文档内容，导致原有签名失效
        PdfDocument pdfDoc = new PdfDocument(reader, new PdfWriter(dest));

        PdfAnnotation comment = new PdfTextAnnotation(new Rectangle(200, 800, 50, 20))
                .setOpen(true)
                .setIconName(new PdfName("Comment"))
                .setTitle(new PdfString("Finally Signed!"))
                .setContents("Bruno Specimen has finally signed the document");
        pdfDoc.getFirstPage().addAnnotation(comment);

        pdfDoc.close();
    }

    /**
     * 在已签名的 PDF 上追加第二个签名（演示多重签名场景）
     */
    public void signAgain(String src, String dest, Certificate[] chain, PrivateKey pk, String digestAlgorithm,
            String provider, PdfSigner.CryptoStandard subfilter, String reason, String location)
            throws GeneralSecurityException, IOException {
        PdfReader reader = new PdfReader(src);
        // 以追加模式进行第二次签名，保留第一个签名的数据不被篡改
        PdfSigner signer = new PdfSigner(reader, new FileOutputStream(dest), new StampingProperties().useAppendMode());

        // 第二个签名字段的位置（位于第一个签名下方）
        Rectangle rect = new Rectangle(36, 700, 200, 100);
        SignerProperties signerProperties = new SignerProperties()
                .setFieldName("Signature2")
                .setReason(reason)
                .setLocation(location)
                .setPageRect(rect)
                .setPageNumber(1);
        signer.setSignerProperties(signerProperties);

        // 使用私钥创建签名对象并执行分离式签名
        PrivateKeySignature pks = new PrivateKeySignature(pk, digestAlgorithm, provider);
        IExternalDigest digest = new BouncyCastleDigest();
        signer.signDetached(digest, pks, chain, null, null, null, 0, subfilter);

    }

    public static void main(String[] args) throws GeneralSecurityException, IOException {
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

        C2_09_SignatureTypes app = new C2_09_SignatureTypes();
        // === 第一组：使用四种不同的认证级别对文档进行签名 ===
        // level_1: UNSPECIFIED — 未指定认证级别，签名后允许所有修改
        app.sign(SRC, DEST + RESULT_FILES[0], chain, pk, DigestAlgorithms.SHA256, provider.getName(),
                PdfSigner.CryptoStandard.CMS, AccessPermissions.UNSPECIFIED,
                "Test 1", "Ghent");
        // level_2: ANNOTATION_MODIFICATION — 仅允许添加注释和修改表单字段
        app.sign(SRC, DEST + RESULT_FILES[1], chain, pk, DigestAlgorithms.SHA256, provider.getName(),
                PdfSigner.CryptoStandard.CMS, AccessPermissions.ANNOTATION_MODIFICATION,
                "Test 1", "Ghent");
        // level_3: FORM_FIELDS_MODIFICATION — 仅允许填写表单字段
        app.sign(SRC, DEST + RESULT_FILES[2], chain, pk, DigestAlgorithms.SHA256, provider.getName(),
                PdfSigner.CryptoStandard.CMS, AccessPermissions.FORM_FIELDS_MODIFICATION,
                "Test 1", "Ghent");
        // level_4: NO_CHANGES_PERMITTED — 不允许任何修改，最严格的认证级别
        app.sign(SRC, DEST + RESULT_FILES[3], chain, pk, DigestAlgorithms.SHA256, provider.getName(),
                PdfSigner.CryptoStandard.CMS, AccessPermissions.NO_CHANGES_PERMITTED,
                "Test 1", "Ghent");

        // === 第二组：在四种权限级别的签名文档上添加注释（追加模式，签名仍有效） ===
        app.addAnnotation(DEST + RESULT_FILES[0], DEST + RESULT_FILES[4]);
        app.addAnnotation(DEST + RESULT_FILES[1], DEST + RESULT_FILES[5]);
        app.addAnnotation(DEST + RESULT_FILES[2], DEST + RESULT_FILES[6]);
        app.addAnnotation(DEST + RESULT_FILES[3], DEST + RESULT_FILES[7]);

        // === 第三组：错误示范与文本追加 ===
        // 未使用追加模式添加注释，签名将被破坏
        app.addWrongAnnotation(DEST + RESULT_FILES[0], DEST + RESULT_FILES[8]);
        // 使用追加模式添加文本，签名保持有效
        app.addText(DEST + RESULT_FILES[0], DEST + RESULT_FILES[9]);

        // === 第四组：在四种权限级别的签名文档上追加第二个签名（多重签名） ===
        app.signAgain(DEST + RESULT_FILES[0], DEST + RESULT_FILES[10], chain, pk,
                DigestAlgorithms.SHA256, provider.getName(),
                PdfSigner.CryptoStandard.CMS, "Second signature test", "Gent");
        app.signAgain(DEST + RESULT_FILES[1], DEST + RESULT_FILES[11], chain, pk,
                DigestAlgorithms.SHA256, provider.getName(),
                PdfSigner.CryptoStandard.CMS, "Second signature test", "Gent");
        app.signAgain(DEST + RESULT_FILES[2], DEST + RESULT_FILES[12], chain, pk,
                DigestAlgorithms.SHA256, provider.getName(),
                PdfSigner.CryptoStandard.CMS, "Second signature test", "Gent");
        app.signAgain(DEST + RESULT_FILES[3], DEST + RESULT_FILES[13], chain, pk,
                DigestAlgorithms.SHA256, provider.getName(),
                PdfSigner.CryptoStandard.CMS, "Second signature test", "Gent");
    }
}
