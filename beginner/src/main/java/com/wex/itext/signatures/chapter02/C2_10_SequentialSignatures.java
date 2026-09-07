package com.wex.itext.signatures.chapter02;

import com.itextpdf.forms.PdfAcroForm;
import com.itextpdf.forms.fields.PdfFormField;
import com.itextpdf.forms.fields.SignatureFormFieldBuilder;
import com.itextpdf.kernel.crypto.DigestAlgorithms;
import com.itextpdf.kernel.pdf.PdfDocument;
import com.itextpdf.kernel.pdf.PdfReader;
import com.itextpdf.kernel.pdf.PdfWriter;
import com.itextpdf.kernel.pdf.StampingProperties;
import com.itextpdf.kernel.pdf.annot.PdfAnnotation;
import com.itextpdf.layout.Document;
import com.itextpdf.layout.element.Cell;
import com.itextpdf.layout.element.Table;
import com.itextpdf.layout.properties.UnitValue;
import com.itextpdf.layout.renderer.CellRenderer;
import com.itextpdf.layout.renderer.DrawContext;
import com.itextpdf.signatures.AccessPermissions;
import com.itextpdf.signatures.BouncyCastleDigest;
import com.itextpdf.signatures.IExternalDigest;
import com.itextpdf.signatures.IExternalSignature;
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

/**
 * 第二章第10节：顺序签名（Sequential Signatures）
 *
 * 演示如何在同一个 PDF 文档上由多个签名者依次进行签名，以及不同认证级别（AccessPermissions）
 * 在多重签名场景下的组合效果。通过四组实验展示：
 * - 认证签名（Certification）与批准签名（Approval）的混合使用
 * - 不同权限级别（FORM_FIELDS_MODIFICATION / UNSPECIFIED / NO_CHANGES_PERMITTED）对后续签名的影响
 * - 签名顺序和权限设置如何决定文档的可用修改范围
 */
public class C2_10_SequentialSignatures {

    /** 签名后 PDF 文件的输出目录 */
    public static final String DEST = "temp/signatures/chapter02/";
    /** 包含三个签名字段的表单 PDF 文件路径 */
    public static final String FORM = "temp/signatures/chapter02/multiple_signatures.pdf";

    /** Classpath 资源路径：Alice 的 PKCS#12 密钥库 */
    public static final String ALICE = "encryption/alice.p12";
    /** Classpath 资源路径：Bob 的 PKCS#12 密钥库 */
    public static final String BOB = "encryption/bob.p12";
    /** Classpath 资源路径：Carol 的 PKCS#12 密钥库 */
    public static final String CAROL = "encryption/carol.p12";

    /** 密钥库的访问密码 */
    public static final char[] PASSWORD = "testpassphrase".toCharArray();

    /**
     * 签名完成后生成的结果文件名列表，按四组实验排列：
     * 每组3个文件（Alice签 → Bob签 → Carol签），共4组 = 12个文件
     */
    public static final String[] RESULT_FILES = new String[] {
            "signed_by_alice.pdf", "signed_by_bob.pdf",
            "signed_by_carol.pdf", "signed_by_alice2.pdf",
            "signed_by_bob2.pdf", "signed_by_carol2.pdf",
            "signed_by_alice3.pdf", "signed_by_bob3.pdf",
            "signed_by_carol3.pdf", "signed_by_alice4.pdf",
            "signed_by_bob4.pdf", "signed_by_carol4.pdf",
    };

    /**
     * 创建包含三个签名字段（sig1、sig2、sig3）的 PDF 表单
     * 每个签名字段通过自定义 CellRenderer 在表格单元格中绘制
     */
    public void createForm() throws IOException {
        PdfDocument pdfDoc = new PdfDocument(new PdfWriter(FORM));
        Document doc = new Document(pdfDoc);

        // 创建单列表格，依次放置三个签名者的标签和对应签名字段
        Table table = new Table(UnitValue.createPercentArray(1)).useAllAvailableWidth();
        table.addCell("Signer 1: Alice");
        table.addCell(createSignatureFieldCell("sig1"));
        table.addCell("Signer 2: Bob");
        table.addCell(createSignatureFieldCell("sig2"));
        table.addCell("Signer 3: Carol");
        table.addCell(createSignatureFieldCell("sig3"));
        doc.add(table);

        doc.close();
    }

    /**
     * 创建一个自定义单元格渲染器，用于在布局表格中嵌入签名字段
     *
     * @param name 签名字段的名称（如 "sig1"、"sig2"）
     * @return 包含签名字段渲染器的单元格
     */
    protected Cell createSignatureFieldCell(String name) {
        Cell cell = new Cell();
        cell.setHeight(50);
        // 设置自定义渲染器，在绘制单元格时同步创建 PDF 签名字段
        cell.setNextRenderer(new SignatureFieldCellRenderer(cell, name));
        return cell;
    }

    /**
     * 对 PDF 文档执行单次签名操作
     *
     * @param keystore  密钥库的 classpath 路径
     * @param provider  加密安全提供者名称
     * @param level     认证级别（AccessPermissions），控制签名后允许的文档修改范围
     * @param src       源 PDF 文件路径
     * @param name      要签名的字段名称（如 "sig1"）
     * @param dest      签名后的输出文件路径
     */
    public void sign(String keystore, String provider, AccessPermissions level, String src, String name, String dest)
            throws GeneralSecurityException, IOException {
        // 加载 PKCS#12 格式的密钥库
        KeyStore ks = KeyStore.getInstance("pkcs12", provider);
        ks.load(new FileInputStream(ClasspathUtil.getResourcePath(keystore)), PASSWORD);
        // 获取密钥库中的第一个别名
        String alias = ks.aliases().nextElement();
        // 从密钥库中提取私钥和证书链
        PrivateKey pk = (PrivateKey) ks.getKey(alias, PASSWORD);
        Certificate[] chain = ks.getCertificateChain(alias);

        PdfReader reader = new PdfReader(src);
        // 使用追加模式（append mode）进行签名，保留已有签名不被破坏
        PdfSigner signer = new PdfSigner(reader, new FileOutputStream(dest), new StampingProperties().useAppendMode());

        // 设置签名属性：指定签名字段名称和认证级别
        SignerProperties signerProperties = new SignerProperties()
                .setFieldName(name)
                .setCertificationLevel(level);
        signer.setSignerProperties(signerProperties);

        // 使用私钥创建签名对象，指定 SHA256 摘要算法
        IExternalSignature pks = new PrivateKeySignature(pk, DigestAlgorithms.SHA256, provider);
        // 创建 Bouncy Castle 摘要器
        IExternalDigest digest = new BouncyCastleDigest();

        // 执行分离式签名（detached），生成 CMS 格式的签名数据嵌入 PDF
        signer.signDetached(digest, pks, chain, null, null, null,
                0, PdfSigner.CryptoStandard.CMS);
    }

    public static void main(String[] args) throws IOException, GeneralSecurityException {
        // 确保输出目录存在
        File file = new File(DEST);
        file.mkdirs();

        // 注册 Bouncy Castle 加密提供者
        BouncyCastleProvider provider = new BouncyCastleProvider();
        Security.addProvider(provider);

        C2_10_SequentialSignatures app = new C2_10_SequentialSignatures();
        // 第一步：创建包含三个签名字段的 PDF 表单
        app.createForm();

        /*
UNSPECIFIED 未指定（批准签名）
不施加任何修改限制，后续签名者也可以自由签署

FORM_FIELDS_MODIFICATION 允许表单修改
签名后只允许填写/修改表单字段，其他修改（如添加注释、修改内容）都会使签名失效

NO_CHANGES_PERMITTED 禁止任何修改
最严格——签名后不允许任何改动，连表单字段都不能填
        */

        // === 第一组（RESULT_FILES[0..2]）：Alice 认证签名 + Bob/Carol 批准签名 ===
        // Alice 以认证签名（允许填写表单字段）签署 sig1，
        // 随后 Bob 和 Carol 分别以批准签名（未认证）签署 sig2 和 sig3
        app.sign(ALICE, provider.getName(), AccessPermissions.FORM_FIELDS_MODIFICATION, FORM, "sig1", DEST + RESULT_FILES[0]);
        app.sign(BOB, provider.getName(), AccessPermissions.UNSPECIFIED, DEST + RESULT_FILES[0], "sig2",
                DEST + RESULT_FILES[1]);
        app.sign(CAROL, provider.getName(), AccessPermissions.UNSPECIFIED, DEST + RESULT_FILES[1], "sig3",
                DEST + RESULT_FILES[2]);

        // === 第二组（RESULT_FILES[3..5]）：Alice/Bob 批准签名 + Carol 认证签名（允许表单修改） ===
        // Alice 和 Bob 均以批准签名签署，Carol 最后以认证签名（允许表单字段修改）签署
        app.sign(ALICE, provider.getName(), AccessPermissions.UNSPECIFIED, FORM, "sig1", DEST + RESULT_FILES[3]);
        app.sign(BOB, provider.getName(), AccessPermissions.UNSPECIFIED, DEST + RESULT_FILES[3], "sig2",
                DEST + RESULT_FILES[4]);
        app.sign(CAROL, provider.getName(), AccessPermissions.FORM_FIELDS_MODIFICATION, DEST + RESULT_FILES[4], "sig3",
                DEST + RESULT_FILES[5]);

        // === 第三组（RESULT_FILES[6..8]）：Alice/Bob 批准签名 + Carol 认证签名（禁止任何修改） ===
        // Alice 和 Bob 均以批准签名签署，Carol 最后以认证签名（不允许任何修改）签署
        app.sign(ALICE, provider.getName(), AccessPermissions.UNSPECIFIED, FORM, "sig1", DEST + RESULT_FILES[6]);
        app.sign(BOB, provider.getName(), AccessPermissions.UNSPECIFIED, DEST + RESULT_FILES[6], "sig2",
                DEST + RESULT_FILES[7]);
        app.sign(CAROL, provider.getName(), AccessPermissions.NO_CHANGES_PERMITTED, DEST + RESULT_FILES[7], "sig3",
                DEST + RESULT_FILES[8]);

        // === 第四组（RESULT_FILES[9..11]）：Alice 认证签名 + Bob 批准签名 + Carol 认证签名 ===
        // Alice 以认证签名（允许表单字段修改）签署，Bob 以批准签名签署，
        // Carol 最后再以认证签名（允许表单字段修改）签署
        app.sign(ALICE, provider.getName(), AccessPermissions.FORM_FIELDS_MODIFICATION, FORM, "sig1", DEST + RESULT_FILES[9]);
        app.sign(BOB, provider.getName(), AccessPermissions.UNSPECIFIED, DEST + RESULT_FILES[9], "sig2",
                DEST + RESULT_FILES[10]);
        app.sign(CAROL, provider.getName(), AccessPermissions.FORM_FIELDS_MODIFICATION, DEST + RESULT_FILES[10], "sig3",
                DEST + RESULT_FILES[11]);
    }

    /**
     * 自定义单元格渲染器：在布局表格单元格被绘制时，同步在 PDF 中创建对应的签名字段
     * 核心原理：重写 CellRenderer 的 draw 方法，在单元格渲染完成后利用 DrawContext
     * 获取单元格的占据区域（BBox），以此作为签名字段的外观矩形
     */
    private static class SignatureFieldCellRenderer extends CellRenderer {
        /** 签名字段的名称 */
        public String name;

        public SignatureFieldCellRenderer(Cell modelElement, String name) {
            super(modelElement);
            this.name = name;
        }

        @Override
        public void draw(DrawContext drawContext) {
            // 先执行默认的单元格绘制
            super.draw(drawContext);
            // 在单元格占据的区域创建签名字段
            PdfFormField field = new SignatureFormFieldBuilder(drawContext.getDocument(), name)
                    .setWidgetRectangle(getOccupiedAreaBBox()).createSignature();
            // 设置签名外观的高亮模式为反色（点击时反转颜色）
            field.getWidgets().get(0).setHighlightMode(PdfAnnotation.HIGHLIGHT_INVERT);
            // 设置签名字段为可打印
            field.getWidgets().get(0).setFlags(PdfAnnotation.PRINT);
            // 将签名字段添加到 PDF 的 AcroForm 中
            PdfAcroForm.getAcroForm(drawContext.getDocument(), true).addField(field);
        }
    }
}
