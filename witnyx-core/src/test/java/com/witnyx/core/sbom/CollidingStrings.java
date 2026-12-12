package com.witnyx.core.sbom;

import java.util.ArrayList;
import java.util.List;

/**
 * Distinct strings that share one hash code, as a hostile SBOM can choose its refs, names and attributes: "Aa" and
 * "BB" have the same hash code, so every string made of k such pairs has the hash code of "Aa" repeated k times.
 */
final class CollidingStrings {

    private CollidingStrings() {
    }

    /** 2<sup>k</sup> distinct strings of 2k characters with one hash code. */
    static List<String> of(int k) {
        List<String> strings = List.of("");
        for (int i = 0; i < k; i++) {
            List<String> longer = new ArrayList<>(strings.size() * 2);
            for (String s : strings) {
                longer.add(s + "Aa");
                longer.add(s + "BB");
            }
            strings = longer;
        }
        return strings;
    }
}
