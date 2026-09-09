package com.wex.itext.signatures.chapter05;

import com.itextpdf.bouncycastle.asn1.tsp.TSTInfoBC;
import com.itextpdf.forms.PdfAcroForm;
import com.itextpdf.kernel.geom.Rectangle;
import com.itextpdf.kernel.pdf.PdfDictionary;
import com.itextpdf.kernel.pdf.PdfDocument;
import com.itextpdf.kernel.pdf.PdfName;
import com.itextpdf.kernel.pdf.PdfReader;
import com.itextpdf.kernel.pdf.PdfString;
import com.itextpdf.kernel.pdf.annot.PdfWidgetAnnotation;
import com.itextpdf.signatures.CertificateInfo;
import com.itextpdf.signatures.PdfPKCS7;
import com.itextpdf.signatures.SignaturePermissions;
import com.itextpdf.signatures.SignatureUtil;
import com.itextpdf.signatures.TimestampConstants;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.Security;
import java.security.cert.X509Certificate;
import java.text.SimpleDateFormat;
import java.util.List;
import org.bouncycastle.asn1.tsp.TSTInfo;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/**
 * 第五章示例02：签名信息提取与解析。
 *
 * <p>本示例演示如何从已签名的 PDF 文档中提取详细的签名信息，包括：</p>
 * <ul>
 *   <li>签名字段的可见性与位置（页面坐标）</li>
 *   <li>摘要算法与加密算法</li>
 *   <li>签名者证书中的姓名（CN 字段）及可选的备用名称</li>
 *   <li>签名时间戳（包括 TSA 时间戳服务的信息）</li>
 *   <li>签名的位置（Location）、原因（Reason）和联系信息（ContactInfo）</li>
 *   <li>签名权限（SignaturePermissions）：认证/批准类型、字段填写权限、注释权限、字段锁定</li>
 * </ul>
 *
 * <p>核心类说明：</p>
 * <ul>
 *   <li>{@link PdfPKCS7} — 解析 CMS/PKCS#7 签名数据，提供摘要算法、签名算法、证书等信息</li>
 *   <li>{@link SignaturePermissions} — 解析签名施加的文档权限限制（如字段锁定、是否允许注释等）</li>
 *   <li>{@link CertificateInfo} — 从 X.509 证书中提取主题字段信息</li>
 *   <li>{@link TSTInfoBC} — 解析时间戳令牌中的 TSA 信息</li>
 * </ul>
 */
public class C5_02_SignatureInfo {
    /** 签名信息输出目录 */
    public static final String DEST = "temp/signatures/chapter05/";

    /** 示例1：四人依次签名（Alice → Bob → Carol → Dave）的文档，包含认证 + 批准签名及字段锁定 */
    public static final String EXAMPLE1 = "pdfs/step_4_signed_by_alice_bob_carol_and_dave.pdf";
    /** 示例2：使用 RIPEMD160 摘要算法和 ETSI.CAdES.detached 格式的单签名文档 */
    public static final String EXAMPLE2 = "pdfs/hello_signed4.pdf";
    /** 示例3：包含签名者备用名称（Alternative Name）元数据的签名文档 */
    public static final String EXAMPLE3 = "pdfs/field_metadata.pdf";

    /** 三个示例文件的预期控制台输出（用于验证程序运行结果是否正确） */
    public static final String EXPECTED_OUTPUT =
            "./src/test/resources/pdfs/step_4_signed_by_alice_bob_carol_and_dave.pdf\n" +
                    "===== sig1 =====\n" +
                    "Field on page 1; llx: 36.0, lly: 728.02, urx: 559.0; ury: 779.02\n" +
                    "Signature covers whole document: false\n" +
                    "Document revision: 1 of 4\n" +
                    "Integrity check OK? true\n" +
                    "Digest algorithm: SHA256\n" +
                    "Encryption algorithm: RSA\n" +
                    "Filter subtype: /adbe.pkcs7.detached\n" +
                    "Name of the signer: Alice Specimen\n" +
                    "Signed on: 2016-02-23\n" +
                    "Location: \n" +
                    "Reason: \n" +
                    "Contact info: \n" +
                    "Signature type: certification\n" +
                    "Filling out fields allowed: true\n" +
                    "Adding annotations allowed: false\n" +
                    "===== sig2 =====\n" +
                    "Field on page 1; llx: 36.0, lly: 629.04, urx: 559.0; ury: 680.04\n" +
                    "Signature covers whole document: false\n" +
                    "Document revision: 2 of 4\n" +
                    "Integrity check OK? true\n" +
                    "Digest algorithm: SHA256\n" +
                    "Encryption algorithm: RSA\n" +
                    "Filter subtype: /adbe.pkcs7.detached\n" +
                    "Name of the signer: Bob Specimen\n" +
                    "Signed on: 2016-02-23\n" +
                    "Location: \n" +
                    "Reason: \n" +
                    "Contact info: \n" +
                    "Signature type: approval\n" +
                    "Filling out fields allowed: true\n" +
                    "Adding annotations allowed: false\n" +
                    "Lock: /Include[sig1 approved_bob sig2 ]\n" +
                    "===== sig3 =====\n" +
                    "Field on page 1; llx: 36.0, lly: 530.05, urx: 559.0; ury: 581.05\n" +
                    "Signature covers whole document: false\n" +
                    "Document revision: 3 of 4\n" +
                    "Integrity check OK? true\n" +
                    "Digest algorithm: SHA256\n" +
                    "Encryption algorithm: RSA\n" +
                    "Filter subtype: /adbe.pkcs7.detached\n" +
                    "Name of the signer: Carol Specimen\n" +
                    "Signed on: 2016-02-23\n" +
                    "Location: \n" +
                    "Reason: \n" +
                    "Contact info: \n" +
                    "Signature type: approval\n" +
                    "Filling out fields allowed: true\n" +
                    "Adding annotations allowed: false\n" +
                    "Lock: /Include[sig1 approved_bob sig2 ]\n" +
                    "Lock: /Exclude[approved_dave sig4 ]\n" +
                    "===== sig4 =====\n" +
                    "Field on page 1; llx: 36.0, lly: 431.07, urx: 559.0; ury: 482.07\n" +
                    "Signature covers whole document: true\n" +
                    "Document revision: 4 of 4\n" +
                    "Integrity check OK? true\n" +
                    "Digest algorithm: SHA256\n" +
                    "Encryption algorithm: RSA\n" +
                    "Filter subtype: /adbe.pkcs7.detached\n" +
                    "Name of the signer: Dave Specimen\n" +
                    "Signed on: 2016-02-23\n" +
                    "Location: \n" +
                    "Reason: \n" +
                    "Contact info: \n" +
                    "Signature type: approval\n" +
                    "Filling out fields allowed: false\n" +
                    "Adding annotations allowed: false\n" +
                    "Lock: /Include[sig1 approved_bob sig2 ]\n" +
                    "Lock: /Exclude[approved_dave sig4 ]\n" +
                    "./src/test/resources/pdfs/hello_signed4.pdf\n" +
                    "===== sig =====\n" +
                    "Field on page 1; llx: 36.0, lly: 648.0, urx: 236.0; ury: 748.0\n" +
                    "Signature covers whole document: true\n" +
                    "Document revision: 1 of 1\n" +
                    "Integrity check OK? true\n" +
                    "Digest algorithm: RIPEMD160\n" +
                    "Encryption algorithm: RSA\n" +
                    "Filter subtype: /ETSI.CAdES.detached\n" +
                    "Name of the signer: Bruno Specimen\n" +
                    "Signed on: 2016-02-23\n" +
                    "Location: Ghent\n" +
                    "Reason: Test 4\n" +
                    "Contact info: \n" +
                    "Signature type: approval\n" +
                    "Filling out fields allowed: true\n" +
                    "Adding annotations allowed: true\n" +
                    "./src/test/resources/pdfs/field_metadata.pdf\n" +
                    "===== Signature1 =====\n" +
                    "Field on page 1; llx: 46.0674, lly: 472.172, urx: 332.563; ury: 726.831\n" +
                    "Signature covers whole document: true\n" +
                    "Document revision: 1 of 1\n" +
                    "Integrity check OK? true\n" +
                    "Digest algorithm: SHA256\n" +
                    "Encryption algorithm: RSA\n" +
                    "Filter subtype: /adbe.pkcs7.detached\n" +
                    "Name of the signer: Bruno Specimen\n" +
                    "Alternative name of the signer: Bruno L. Specimen\n" +
                    "Signed on: 2016-02-23\n" +
                    "Location: Ghent\n" +
                    "Reason: Test metadata\n" +
                    "Contact info: 555 123 456\n" +
                    "Signature type: approval\n" +
                    "Filling out fields allowed: true\n" +
                    "Adding annotations allowed: true\n";

    /**
     * 检查单个签名的详细信息，并累积传递签名权限。
     *
     * <p>该方法依次提取并打印以下签名属性：</p>
     * <ol>
     *   <li>签名字段的位置和可见性</li>
     *   <li>摘要算法、加密算法和过滤器子类型</li>
     *   <li>签名者姓名（从证书的 CN 字段提取）</li>
     *   <li>签名时间（注意：getSignDate 仅依赖签名者声明，不如时间戳安全）</li>
     *   <li>TSA 时间戳信息（如果存在）</li>
     *   <li>签名的位置和原因</li>
     *   <li>联系信息（从签名字典中直接读取 ContactInfo 属性）</li>
     *   <li>签名权限（认证/批准、字段填写、注释、字段锁定）</li>
     * </ol>
     *
     * @param pdfDoc   PDF 文档对象
     * @param signUtil 签名工具类，用于读取签名数据
     * @param form     PDF 表单对象，用于获取签名字段的 Widget 注解
     * @param name     签名字段的名称
     * @param perms    前一个签名累积的权限对象，首个签名传 null
     * @return 当前签名累积后的权限对象，供后续签名继续使用
     */
    public SignaturePermissions inspectSignature(PdfDocument pdfDoc, SignatureUtil signUtil, PdfAcroForm form,
            String name, SignaturePermissions perms) throws GeneralSecurityException {
        // 获取签名字段的 Widget 注解列表（决定签名在页面上的可见区域）
        List<PdfWidgetAnnotation> widgets = form.getField(name).getWidgets();

        // 检查签名字段的可见性和位置：宽高为 0 表示不可见签名
        if (widgets != null && widgets.size() > 0) {
            Rectangle pos = widgets.get(0).getRectangle().toRectangle();
            int pageNum = pdfDoc.getPageNumber(widgets.get(0).getPage());
            if (pos.getWidth() == 0 || pos.getHeight() == 0) {
                System.out.println("Invisible signature");
            } else {
                // 打印签名字段在页面上的矩形坐标（左下角为原点）
                System.out.println(String.format("Field on page %s; llx: %s, lly: %s, urx: %s; ury: %s",
                        pageNum, pos.getLeft(), pos.getBottom(), pos.getRight(), pos.getTop()));
            }
        }

        // 解析 CMS/PKCS#7 签名数据，获取摘要算法、签名算法和过滤器子类型
        PdfPKCS7 pkcs7 = verifySignature(signUtil, name);
        System.out.println("Digest algorithm: " + pkcs7.getDigestAlgorithmName());
        System.out.println("Encryption algorithm: " + pkcs7.getSignatureAlgorithmName());
        System.out.println("Filter subtype: " + pkcs7.getFilterSubtype());

        // 从签名证书中提取签名者的 CN（Common Name）字段作为签名者姓名
        X509Certificate cert = (X509Certificate) pkcs7.getSigningCertificate();
        System.out.println("Name of the signer: " + CertificateInfo.getSubjectFields(cert).getField("CN"));
        if (pkcs7.getSignName() != null) {
            System.out.println("Alternative name of the signer: " + pkcs7.getSignName());
        }

        // 获取签名时间（注意：此时间来自签名者的声明，并非安全时间源）
        SimpleDateFormat date_format = new SimpleDateFormat("yyyy-MM-dd");

        // getSignDate() 仅依赖签名者自身声明的时间，安全性不如 TSA 时间戳；
        // 该值只有在签名可信的前提下才值得参考，不能用于签名验证
        System.out.println("Signed on: " + date_format.format(pkcs7.getSignDate().getTime()));

        // 如果签名附带了 TSA 时间戳，则解析时间戳令牌中的详细信息
        // 时间戳由时间戳权威机构（TSA）提供，是比签名日期更可靠的签名时间来源
        if (TimestampConstants.UNDEFINED_TIMESTAMP_DATE != pkcs7.getTimeStampDate()) {
            System.out.println("TimeStamp: " + date_format.format(pkcs7.getTimeStampDate().getTime()));
            TSTInfo ts = ((TSTInfoBC) pkcs7.getTimeStampTokenInfo()).getTstInfo();
            System.out.println("TimeStamp service: " + ts.getTsa());
            System.out.println("Timestamp verified? " + pkcs7.verifyTimestampImprint());
        }

        System.out.println("Location: " + pkcs7.getLocation());
        System.out.println("Reason: " + pkcs7.getReason());

        // 对于 PdfPKCS7 未直接提供的属性（如联系信息），需要从签名原始字典中按名称读取
        PdfDictionary sigDict = signUtil.getSignatureDictionary(name);
        PdfString contact = sigDict.getAsString(PdfName.ContactInfo);
        if (contact != null) {
            System.out.println("Contact info: " + contact);
        }

        // 每个新签名只能增加（不能减少）文档限制；
        // 传入前一个签名的 perms 对象以累积权限链，首个签名传 null
        perms = new SignaturePermissions(sigDict, perms);
        // 判断签名类型：certification（认证签名，通常是第一个）或 approval（批准签名）
        System.out.println("Signature type: " + (perms.isCertification() ? "certification" : "approval"));
        System.out.println("Filling out fields allowed: " + perms.isFillInAllowed());
        System.out.println("Adding annotations allowed: " + perms.isAnnotationsAllowed());
        for (SignaturePermissions.FieldLock lock : perms.getFieldLocks()) {
            System.out.println("Lock: " + lock.toString());
        }

        return perms;
    }

    /**
     * 验证签名的完整性和基本信息（覆盖范围、修订版本、完整性校验）。
     *
     * @param signUtil 签名工具类
     * @param name     签名字段名称
     * @return 解析后的 PKCS#7 签名数据对象
     */
    public PdfPKCS7 verifySignature(SignatureUtil signUtil, String name) throws GeneralSecurityException {
        PdfPKCS7 pkcs7 = signUtil.readSignatureData(name);

        // 检查签名是否覆盖整个文档（部分签名仅覆盖签名时的文档修订版本）
        System.out.println("Signature covers whole document: " + signUtil.signatureCoversWholeDocument(name));
        // 获取当前签名对应的文档修订版本号（如 "2 of 4" 表示第 2 版共 4 版）
        System.out.println("Document revision: " + signUtil.getRevision(name) + " of " + signUtil.getTotalRevisions());
        // 验证签名数据的完整性和真实性（检查哈希是否匹配、证书是否有效）
        System.out.println("Integrity check OK? " + pkcs7.verifySignatureIntegrityAndAuthenticity());

        return pkcs7;
    }

    /**
     * 检查指定 PDF 文件中的所有签名，依次提取每个签名的详细信息。
     *
     * @param path PDF 文件路径（classpath 资源路径）
     */
    public void inspectSignatures(String path) throws IOException, GeneralSecurityException {
        PdfDocument pdfDoc = new PdfDocument(new PdfReader(path));
        PdfAcroForm form = PdfAcroForm.getAcroForm(pdfDoc, false);
        // perms 初始为 null，随着遍历每个签名逐步累积权限链
        SignaturePermissions perms = null;
        SignatureUtil signUtil = new SignatureUtil(pdfDoc);
        // 获取文档中所有签名字段的名称列表（按签名顺序排列）
        List<String> names = signUtil.getSignatureNames();

        System.out.println(path);
        for (String name : names) {
            System.out.println("===== " + name + " =====");
            perms = inspectSignature(pdfDoc, signUtil, form, name, perms);
        }
    }

    /**
     * 程序入口：注册安全提供者后，依次检查三个示例 PDF 中的签名信息。
     *
     * <p>执行流程：</p>
     * <ol>
     *   <li>注册 Bouncy Castle 加密提供者（提供 CMS/PKCS#7 解析能力）</li>
     *   <li>检查四人依次签名的文档（含认证、批准、字段锁定）</li>
     *   <li>检查使用 RIPEMD160 摘要和 CAdES 格式的签名文档</li>
     *   <li>检查包含签名者备用名称元数据的签名文档</li>
     * </ol>
     */
    public static void main(String[] args) throws IOException, GeneralSecurityException {
        // 注册 Bouncy Castle 加密提供者
        BouncyCastleProvider provider = new BouncyCastleProvider();
        Security.addProvider(provider);

        C5_02_SignatureInfo app = new C5_02_SignatureInfo();
        // 示例1：四人依次签名（Alice 认证 + Bob/Carol/Dave 批准，含字段锁定）
        app.inspectSignatures(EXAMPLE1);
//        // 示例2：使用 RIPEMD160 摘要算法和 CAdES 格式的单签名
//        app.inspectSignatures(EXAMPLE2);
        // 示例3：包含签名者备用名称（Alternative Name）的签名
//        app.inspectSignatures(EXAMPLE3);
    }
}
