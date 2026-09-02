package com.wex.itext.signatures;

import java.util.Objects;

/**
 * ClasspathUtil
 *
 * @author WangPanYong
 * @since 2026/09/01
 */
public class ClasspathUtil {

    /**
     * getResourcePath
     *
     * @param resource resource
     * @return java.lang.String
     * @author WangPanYong
     * @since 2026/09/01 13:20
     **/
    public static String getResourcePath(String resource) {
        return Objects.requireNonNull(ClasspathUtil.class.getClassLoader().getResource(resource), "Resource not found: " + resource).getPath();
    }

    public static void main(String[] args) {
        System.out.println(getResourcePath("img/1t3xt.gif"));
    }
}
