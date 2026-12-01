package com.witnyx.core.sbom;

import java.util.Locale;

/** Normalises hash algorithm names across CycloneDX ("SHA-512") and SPDX ("SHA512"). */
public final class HashAlgorithms {

    private HashAlgorithms() {
    }

    public static String normalize(String algorithm) {
        String a = algorithm.trim().toUpperCase(Locale.ROOT).replace('_', '-');
        if (a.matches("SHA\\d+")) {
            return "SHA-" + a.substring(3);
        }
        return a;
    }
}
