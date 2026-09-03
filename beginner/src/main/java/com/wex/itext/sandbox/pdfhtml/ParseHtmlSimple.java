package com.wex.itext.sandbox.pdfhtml;

import com.itextpdf.html2pdf.ConverterProperties;
import com.itextpdf.html2pdf.HtmlConverter;
import com.itextpdf.html2pdf.css.apply.impl.DefaultCssApplierFactory;
import com.wex.itext.sandbox.pdfhtml.colorblindness.ColorBlindnessCssApplierFactory;
import com.wex.itext.sandbox.pdfhtml.colorblindness.ColorBlindnessTransforms;
import com.wex.itext.signatures.ClasspathUtil;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;

/*
 * ParseHtmlSimple.java
 *
 * Example showing basic HTML to PDF conversion with resource resolution.
 * Demonstrates simple HtmlConverter usage with base URI configuration.
 */

public class ParseHtmlSimple {
    public static final String SRC = "pdfhtml/rainbow/";
    public static final String DEST = "temp/sandbox/pdfhtml/rainbow_simple.pdf";

    public static void main(String[] args) throws IOException {
        String currentSrc = ClasspathUtil.getResourcePath(SRC + "rainbow.html");
        File file = new File(DEST);
        file.getParentFile().mkdirs();

        new ParseHtmlSimple().manipulatePdf(currentSrc, DEST, SRC);
    }

    public void manipulatePdf(String htmlSource, String pdfDest, String resourceLoc) throws IOException {
        // Base URI is required to resolve the path to source files
        ConverterProperties converterProperties = new ConverterProperties().setBaseUri(resourceLoc);
        // Create custom css applier factory.
        // Current custom css applier factory handle <div> and <span> tags of html and returns corresponding css applier.
        // All of that css appliers change value of RGB colors
        // to simulate color blindness of people (like Tritanopia, Achromatopsia, etc.)
        DefaultCssApplierFactory cssApplierFactory =
                new ColorBlindnessCssApplierFactory(ColorBlindnessTransforms.DEUTERANOMALY);
        converterProperties.setCssApplierFactory(cssApplierFactory);


        HtmlConverter.convertToPdf(new FileInputStream(htmlSource), new FileOutputStream(pdfDest), converterProperties);
    }
}
