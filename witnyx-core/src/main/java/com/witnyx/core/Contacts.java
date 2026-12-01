package com.witnyx.core;

import java.util.regex.Pattern;

/**
 * Finds contact details in free text: an approver in .witnyx.yml, a contact in SECURITY.md. The SBOM quality
 * rules do not use this; they keep R1's whole-value isEmail.
 */
public final class Contacts {

    /**
     * An email address anywhere in the text. The domain must end in an alphabetic top-level domain, so a pinned
     * package such as lodash@4.17.21 is not taken for an address.
     */
    private static final Pattern EMAIL = Pattern.compile("(?<![^\\s@()<>])[^\\s@()<>]++@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}");

    private Contacts() {
    }

    public static boolean containsEmail(String text) {
        return text != null && EMAIL.matcher(text).find();
    }
}
