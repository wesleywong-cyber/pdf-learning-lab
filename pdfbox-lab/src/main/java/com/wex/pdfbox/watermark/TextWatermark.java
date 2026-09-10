package com.wex.pdfbox.watermark;

import org.apache.pdfbox.Loader;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.PDPage;
import org.apache.pdfbox.pdmodel.PDPageContentStream;
import org.apache.pdfbox.pdmodel.font.PDFont;
import org.apache.pdfbox.pdmodel.font.PDType1Font;
import org.apache.pdfbox.pdmodel.font.Standard14Fonts;
import org.apache.pdfbox.pdmodel.graphics.state.PDExtendedGraphicsState;

import java.awt.Color;
import java.io.File;
import java.io.IOException;

/**
 * PDFBox 文字水印示例
 *
 * <p>演示如何使用 PDFBox 在已有 PDF 文档上添加文字水印，涵盖：</p>
 * <ul>
 *   <li>斜角水印（旋转 45° 覆盖页面中心）— 最常见的"机密"、"草稿"水印样式</li>
 *   <li>全页平铺水印（多个水印文字重复铺满整个页面）</li>
 *   <li>自定义水印参数（字体、字号、颜色、透明度、旋转角度）</li>
 * </ul>
 *
 * <h3>核心原理</h3>
 * <p>PDFBox 添加水印的本质是：在已有页面的内容流之上，追加一个新的内容流（Append Mode），
 * 在其中绘制文字。通过 {@link PDPageContentStream} 的构造函数传入
 * {@code AppendMode.APPEND} 参数，确保不覆盖原有内容。</p>
 *
 * <h3>关键技术点</h3>
 * <ul>
 *   <li><b>坐标变换矩阵（CTM）</b>：通过 {@code transform()} 方法实现平移和旋转，
 *       将文字绘制到页面中心并旋转指定角度</li>
 *   <li><b>透明度控制</b>：通过 {@link PDExtendedGraphicsState} 设置
 *       {@code NonStrokingAlphaConstant}（非描边操作的 alpha 值）实现半透明效果</li>
 *   <li><b>字体选择</b>：示例使用 PDF 标准字体 Helvetica（14 种内置字体之一），
 *       如需中文水印则需加载 TTF 字体文件（见 {@code addChineseWatermark} 方法）</li>
 * </ul>
 *
 * <h3>使用方法</h3>
 * <p>修改 {@link #INPUT_PDF} 和 {@link #OUTPUT_DIR} 为本地文件路径后直接运行 main 方法。</p>
 */
public class TextWatermark {

    /** 输入 PDF 文件路径（本地绝对路径，按需修改） */
    public static final String INPUT_PDF = "F:/Projects/pdf-learning-lab/beginner/src/main/resources/pdfs/hello.pdf";

    /** 输出目录（添加水印后的 PDF 保存位置） */
    public static final String OUTPUT_DIR = "F:/Projects/pdf-learning-lab/pdfbox-lab/temp/watermark/";

    public static void main(String[] args) throws IOException {
        // 确保输出目录存在
        new File(OUTPUT_DIR).mkdirs();

        // === 示例 1：单页斜角水印（"CONFIDENTIAL" 旋转 45° 居中显示）===
        addDiagonalWatermark(INPUT_PDF, OUTPUT_DIR + "text_diagonal_watermark.pdf",
                "CONFIDENTIAL", 50, 45, new Color(255, 0, 0), 0.3f);

        // === 示例 2：全页平铺水印（"DRAFT" 重复铺满整个页面）===
        addTiledWatermark(INPUT_PDF, OUTPUT_DIR + "text_tiled_watermark.pdf",
                "DRAFT", 30, 45, new Color(128, 128, 128), 0.2f);

        // === 示例 3：自定义位置水印（页面底部居中）===
        addPositionedWatermark(INPUT_PDF, OUTPUT_DIR + "text_positioned_watermark.pdf",
                "TOP SECRET", 36, 0, new Color(0, 0, 255), 0.4f);
    }

    /**
     * 在 PDF 每页中心添加斜角水印（旋转指定角度）
     *
     * <p>实现步骤：</p>
     * <ol>
     *   <li>加载 PDF 文档</li>
     *   <li>遍历每一页，获取页面尺寸</li>
     *   <li>创建追加模式的内容流（不覆盖原有内容）</li>
     *   <li>设置透明度（Graphics State）</li>
     *   <li>通过坐标变换矩阵将原点平移到页面中心，并旋转指定角度</li>
     *   <li>计算文字宽度，使文字水平居中</li>
     *   <li>绘制文字并关闭文档</li>
     * </ol>
     *
     * @param inputPath    输入 PDF 文件路径
     * @param outputPath   输出 PDF 文件路径（添加水印后）
     * @param text         水印文字内容
     * @param fontSize     字号（pt）
     * @param angleDegrees 旋转角度（度），45° 为最常见的斜角水印
     * @param color        水印颜色
     * @param alpha        透明度（0.0=完全透明，1.0=完全不透明），建议 0.2~0.4
     */
    public static void addDiagonalWatermark(String inputPath, String outputPath,
            String text, float fontSize, float angleDegrees, Color color, float alpha) throws IOException {
        try (PDDocument document = Loader.loadPDF(new File(inputPath))) {
            // 创建标准字体（Helvetica 是 PDF 14 种内置字体之一，无需嵌入字体文件）
            PDFont font = new PDType1Font(Standard14Fonts.FontName.HELVETICA_BOLD);

            for (PDPage page : document.getPages()) {
                // 获取页面尺寸（单位：pt，1pt = 1/72 英寸）
                float pageWidth = page.getMediaBox().getWidth();
                float pageHeight = page.getMediaBox().getHeight();

                // 以追加模式（APPEND）打开内容流，确保不覆盖页面原有内容
                try (PDPageContentStream cs = new PDPageContentStream(
                        document, page, PDPageContentStream.AppendMode.APPEND, true, true)) {

                    // 设置透明度：创建扩展图形状态，设置非描边操作的 alpha 值
                    PDExtendedGraphicsState graphicsState = new PDExtendedGraphicsState();
                    graphicsState.setNonStrokingAlphaConstant(alpha);
                    graphicsState.setStrokingAlphaConstant(alpha);
                    cs.setGraphicsStateParameters(graphicsState);

                    // 设置字体和颜色
                    cs.setFont(font, fontSize);
                    cs.setNonStrokingColor(color);

                    // 坐标变换：先平移到页面中心，再旋转指定角度
                    // PDF 坐标系原点在左下角，X 向右，Y 向上
                    cs.transform(new org.apache.pdfbox.util.Matrix(
                            (float) Math.cos(Math.toRadians(angleDegrees)),
                            (float) Math.sin(Math.toRadians(angleDegrees)),
                            -(float) Math.sin(Math.toRadians(angleDegrees)),
                            (float) Math.cos(Math.toRadians(angleDegrees)),
                            pageWidth / 2,
                            pageHeight / 2));

                    // 计算文字宽度，使文字水平居中于旋转后的坐标系
                    float textWidth = font.getStringWidth(text) / 1000 * fontSize;
                    cs.beginText();
                    cs.newLineAtOffset(-textWidth / 2, 0);
                    cs.showText(text);
                    cs.endText();
                }
            }

            document.save(outputPath);
            System.out.println("斜角水印已添加: " + outputPath);
        }
    }

    /**
     * 在 PDF 每页添加平铺水印（水印文字重复铺满整个页面）
     *
     * <p>实现步骤：在页面上按网格状排列，每隔固定间距绘制一个旋转的水印文字，
     * 形成"满版水印"效果。常用于"草稿"、"样本"等标识。</p>
     *
     * @param inputPath    输入 PDF 文件路径
     * @param outputPath   输出 PDF 文件路径
     * @param text         水印文字内容
     * @param fontSize     字号（pt）
     * @param angleDegrees 旋转角度（度）
     * @param color        水印颜色
     * @param alpha        透明度（0.0~1.0）
     */
    public static void addTiledWatermark(String inputPath, String outputPath,
            String text, float fontSize, float angleDegrees, Color color, float alpha) throws IOException {
        try (PDDocument document = Loader.loadPDF(new File(inputPath))) {
            PDFont font = new PDType1Font(Standard14Fonts.FontName.HELVETICA_BOLD);

            // 平铺间距：水平间距和垂直间距（pt）
            float xSpacing = 200;
            float ySpacing = 150;

            for (PDPage page : document.getPages()) {
                float pageWidth = page.getMediaBox().getWidth();
                float pageHeight = page.getMediaBox().getHeight();

                try (PDPageContentStream cs = new PDPageContentStream(
                        document, page, PDPageContentStream.AppendMode.APPEND, true, true)) {

                    // 设置透明度
                    PDExtendedGraphicsState graphicsState = new PDExtendedGraphicsState();
                    graphicsState.setNonStrokingAlphaConstant(alpha);
                    cs.setGraphicsStateParameters(graphicsState);

                    cs.setFont(font, fontSize);
                    cs.setNonStrokingColor(color);

                    // 按网格遍历，在每个位置绘制旋转的水印文字
                    for (float y = 0; y < pageHeight + ySpacing; y += ySpacing) {
                        for (float x = -100; x < pageWidth + xSpacing; x += xSpacing) {
                            // 保存当前图形状态（以便恢复平移和旋转）
                            cs.transform(new org.apache.pdfbox.util.Matrix(
                                    (float) Math.cos(Math.toRadians(angleDegrees)),
                                    (float) Math.sin(Math.toRadians(angleDegrees)),
                                    -(float) Math.sin(Math.toRadians(angleDegrees)),
                                    (float) Math.cos(Math.toRadians(angleDegrees)),
                                    x, y));

                            cs.beginText();
                            cs.showText(text);
                            cs.endText();

                            // 恢复变换矩阵（通过反向变换抵消）
                            cs.transform(new org.apache.pdfbox.util.Matrix(
                                    (float) Math.cos(Math.toRadians(-angleDegrees)),
                                    (float) Math.sin(Math.toRadians(-angleDegrees)),
                                    -(float) Math.sin(Math.toRadians(-angleDegrees)),
                                    (float) Math.cos(Math.toRadians(-angleDegrees)),
                                    -x, -y));
                        }
                    }
                }
            }

            document.save(outputPath);
            System.out.println("平铺水印已添加: " + outputPath);
        }
    }

    /**
     * 在 PDF 每页的指定位置添加水印（不旋转，水平居中于页面底部）
     *
     * <p>适用于在每页底部添加版权声明、页码标注等场景。</p>
     *
     * @param inputPath    输入 PDF 文件路径
     * @param outputPath   输出 PDF 文件路径
     * @param text         水印文字内容
     * @param fontSize     字号（pt）
     * @param angleDegrees 旋转角度（度），0 表示水平
     * @param color        水印颜色
     * @param alpha        透明度（0.0~1.0）
     */
    public static void addPositionedWatermark(String inputPath, String outputPath,
            String text, float fontSize, float angleDegrees, Color color, float alpha) throws IOException {
        try (PDDocument document = Loader.loadPDF(new File(inputPath))) {
            PDFont font = new PDType1Font(Standard14Fonts.FontName.HELVETICA);

            // 底部边距（pt）
            float bottomMargin = 40;

            for (PDPage page : document.getPages()) {
                float pageWidth = page.getMediaBox().getWidth();
                float pageHeight = page.getMediaBox().getHeight();

                try (PDPageContentStream cs = new PDPageContentStream(
                        document, page, PDPageContentStream.AppendMode.APPEND, true, true)) {

                    // 设置透明度
                    PDExtendedGraphicsState graphicsState = new PDExtendedGraphicsState();
                    graphicsState.setNonStrokingAlphaConstant(alpha);
                    cs.setGraphicsStateParameters(graphicsState);

                    cs.setFont(font, fontSize);
                    cs.setNonStrokingColor(color);

                    // 计算文字宽度，使其水平居中
                    float textWidth = font.getStringWidth(text) / 1000 * fontSize;
                    float x = (pageWidth - textWidth) / 2;
                    float y = bottomMargin;

                    if (angleDegrees != 0) {
                        // 有旋转时，使用坐标变换
                        cs.transform(new org.apache.pdfbox.util.Matrix(
                                (float) Math.cos(Math.toRadians(angleDegrees)),
                                (float) Math.sin(Math.toRadians(angleDegrees)),
                                -(float) Math.sin(Math.toRadians(angleDegrees)),
                                (float) Math.cos(Math.toRadians(angleDegrees)),
                                pageWidth / 2, y));
                        cs.beginText();
                        cs.newLineAtOffset(-textWidth / 2, 0);
                        cs.showText(text);
                        cs.endText();
                    } else {
                        // 无旋转时，直接定位
                        cs.beginText();
                        cs.newLineAtOffset(x, y);
                        cs.showText(text);
                        cs.endText();
                    }
                }
            }

            document.save(outputPath);
            System.out.println("定位水印已添加: " + outputPath);
        }
    }
}
