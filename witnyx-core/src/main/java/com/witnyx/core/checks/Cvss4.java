/*
 * The macrovector scores (LOOKUP), the highest severity vectors (EQ*_MAXES), the depths (EQ*_DEPTH), the severity
 * levels (LEVELS) and the scoring steps in this file are ported from FIRST's CVSS v4.0 reference calculator,
 * https://github.com/FIRSTdotorg/cvss-v4-calculator (files cvss_lookup.js, max_composed.js, max_severity.js and
 * cvss_score.js, commit c5b0d409ae9f57c44264c6ce5f27d89298e1d32a), under this licence:
 *
 * Copyright (c) 2023 FIRST.ORG, Inc., Red Hat, and contributors
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice, this
 *    list of conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright notice,
 *    this list of conditions and the following disclaimer in the documentation
 *    and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
 * AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
 * DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
 * SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
 * CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
 * OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
 * OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */
package com.witnyx.core.checks;

import com.witnyx.core.report.Severity;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * CVSS v4.0 scores, computed as FIRST's reference calculator computes them (FIRST CVSS v4.0 specification, sections
 * 7 and 8): the vector's macrovector, that macrovector's score from the reference lookup table, and the
 * interpolation towards the next lower macrovectors.
 * <ul>
 *   <li>Threat (E) and Environmental metrics count when the vector carries them, so the score is CVSS-B, CVSS-BT,
 *       CVSS-BE or CVSS-BTE, as the vector is. Supplemental metrics never change it.</li>
 *   <li>A vector must follow section 7: the "CVSS:4.0/" prefix, every Base metric, the metrics in the fixed order of
 *       Table 23, each at most once, with a value the metric has, in the same case.</li>
 * </ul>
 * The tables and steps are ported from FIRST's reference calculator (BSD 2-Clause licence; the header of this file
 * and NOTICE hold it). Copyright (c) 2023 FIRST.ORG, Inc., Red Hat, and contributors.
 */
public final class Cvss4 {

    private static final String PREFIX = "CVSS:4.0/";

    /** The metrics in the order a vector lists them (specification Table 23), each with the values it may take. */
    private static final List<Metric> METRICS = metrics(
            "AV", "N A L P", "AC", "L H", "AT", "N P", "PR", "N L H", "UI", "N P A",
            "VC", "H L N", "VI", "H L N", "VA", "H L N", "SC", "H L N", "SI", "H L N", "SA", "H L N",
            "E", "X A P U",
            "CR", "X H M L", "IR", "X H M L", "AR", "X H M L",
            "MAV", "X N A L P", "MAC", "X L H", "MAT", "X N P", "MPR", "X N L H", "MUI", "X N P A",
            "MVC", "X H L N", "MVI", "X H L N", "MVA", "X H L N",
            "MSC", "X H L N", "MSI", "X S H L N", "MSA", "X S H L N",
            "S", "X N P", "AU", "X N Y", "R", "X A U I", "V", "X D C", "RE", "X L M H",
            "U", "X Clear Green Amber Red");

    /** The Base metrics come first in {@link #METRICS}, and a vector must have all of them. */
    private static final int BASE_METRICS = 11;

    /** The score of each macrovector, by its six EQ levels (cvss_lookup.js). */
    private static final Map<String, Double> LOOKUP = lookup("""
            000000=10 000001=9.9 000010=9.8 000011=9.5 000020=9.5 000021=9.2 000100=10 000101=9.6 000110=9.3
            000111=8.7 000120=9.1 000121=8.1 000200=9.3 000201=9 000210=8.9 000211=8 000220=8.1 000221=6.8
            001000=9.8 001001=9.5 001010=9.5 001011=9.2 001020=9 001021=8.4 001100=9.3 001101=9.2 001110=8.9
            001111=8.1 001120=8.1 001121=6.5 001200=8.8 001201=8 001210=7.8 001211=7 001220=6.9 001221=4.8
            002001=9.2 002011=8.2 002021=7.2 002101=7.9 002111=6.9 002121=5 002201=6.9 002211=5.5 002221=2.7
            010000=9.9 010001=9.7 010010=9.5 010011=9.2 010020=9.2 010021=8.5 010100=9.5 010101=9.1 010110=9
            010111=8.3 010120=8.4 010121=7.1 010200=9.2 010201=8.1 010210=8.2 010211=7.1 010220=7.2 010221=5.3
            011000=9.5 011001=9.3 011010=9.2 011011=8.5 011020=8.5 011021=7.3 011100=9.2 011101=8.2 011110=8
            011111=7.2 011120=7 011121=5.9 011200=8.4 011201=7 011210=7.1 011211=5.2 011220=5 011221=3
            012001=8.6 012011=7.5 012021=5.2 012101=7.1 012111=5.2 012121=2.9 012201=6.3 012211=2.9 012221=1.7
            100000=9.8 100001=9.5 100010=9.4 100011=8.7 100020=9.1 100021=8.1 100100=9.4 100101=8.9 100110=8.6
            100111=7.4 100120=7.7 100121=6.4 100200=8.7 100201=7.5 100210=7.4 100211=6.3 100220=6.3 100221=4.9
            101000=9.4 101001=8.9 101010=8.8 101011=7.7 101020=7.6 101021=6.7 101100=8.6 101101=7.6 101110=7.4
            101111=5.8 101120=5.9 101121=5 101200=7.2 101201=5.7 101210=5.7 101211=5.2 101220=5.2 101221=2.5
            102001=8.3 102011=7 102021=5.4 102101=6.5 102111=5.8 102121=2.6 102201=5.3 102211=2.1 102221=1.3
            110000=9.5 110001=9 110010=8.8 110011=7.6 110020=7.6 110021=7 110100=9 110101=7.7 110110=7.5
            110111=6.2 110120=6.1 110121=5.3 110200=7.7 110201=6.6 110210=6.8 110211=5.9 110220=5.2 110221=3
            111000=8.9 111001=7.8 111010=7.6 111011=6.7 111020=6.2 111021=5.8 111100=7.4 111101=5.9 111110=5.7
            111111=5.7 111120=4.7 111121=2.3 111200=6.1 111201=5.2 111210=5.7 111211=2.9 111220=2.4 111221=1.6
            112001=7.1 112011=5.9 112021=3 112101=5.8 112111=2.6 112121=1.5 112201=2.3 112211=1.3 112221=0.6
            200000=9.3 200001=8.7 200010=8.6 200011=7.2 200020=7.5 200021=5.8 200100=8.6 200101=7.4 200110=7.4
            200111=6.1 200120=5.6 200121=3.4 200200=7 200201=5.4 200210=5.2 200211=4 200220=4 200221=2.2
            201000=8.5 201001=7.5 201010=7.4 201011=5.5 201020=6.2 201021=5.1 201100=7.2 201101=5.7 201110=5.5
            201111=4.1 201120=4.6 201121=1.9 201200=5.3 201201=3.6 201210=3.4 201211=1.9 201220=1.9 201221=0.8
            202001=6.4 202011=5.1 202021=2 202101=4.7 202111=2.1 202121=1.1 202201=2.4 202211=0.9 202221=0.4
            210000=8.8 210001=7.5 210010=7.3 210011=5.3 210020=6 210021=5 210100=7.3 210101=5.5 210110=5.9
            210111=4 210120=4.1 210121=2 210200=5.4 210201=4.3 210210=4.5 210211=2.2 210220=2 210221=1.1
            211000=7.5 211001=5.5 211010=5.8 211011=4.5 211020=4 211021=2.1 211100=6.1 211101=5.1 211110=4.8
            211111=1.8 211120=2 211121=0.9 211200=4.6 211201=1.8 211210=1.7 211211=0.7 211220=0.8 211221=0.2
            212001=5.3 212011=2.4 212021=1.4 212101=2.4 212111=1.2 212121=0.5 212201=1 212211=0.3 212221=0.1
            """);

    /** The highest severity vectors of each EQ level (max_composed.js; specification Tables 24 to 30). */
    private static final List<List<String>> EQ1_MAXES = List.of(
            List.of("AV:N/PR:N/UI:N"),
            List.of("AV:A/PR:N/UI:N", "AV:N/PR:L/UI:N", "AV:N/PR:N/UI:P"),
            List.of("AV:P/PR:N/UI:N", "AV:A/PR:L/UI:P"));
    private static final List<List<String>> EQ2_MAXES = List.of(
            List.of("AC:L/AT:N"),
            List.of("AC:H/AT:N", "AC:L/AT:P"));
    /** By the EQ3 level, then the EQ6 level. The pair 2 and 0 cannot exist. */
    private static final Map<String, List<String>> EQ3_EQ6_MAXES = Map.of(
            "00", List.of("VC:H/VI:H/VA:H/CR:H/IR:H/AR:H"),
            "01", List.of("VC:H/VI:H/VA:L/CR:M/IR:M/AR:H", "VC:H/VI:H/VA:H/CR:M/IR:M/AR:M"),
            "10", List.of("VC:L/VI:H/VA:H/CR:H/IR:H/AR:H", "VC:H/VI:L/VA:H/CR:H/IR:H/AR:H"),
            "11", List.of("VC:L/VI:H/VA:L/CR:H/IR:M/AR:H", "VC:L/VI:H/VA:H/CR:H/IR:M/AR:M",
                    "VC:H/VI:L/VA:H/CR:M/IR:H/AR:M", "VC:H/VI:L/VA:L/CR:M/IR:H/AR:H", "VC:L/VI:L/VA:H/CR:H/IR:H/AR:M"),
            "21", List.of("VC:L/VI:L/VA:L/CR:H/IR:H/AR:H"));
    private static final List<List<String>> EQ4_MAXES = List.of(
            List.of("SC:H/SI:S/SA:S"),
            List.of("SC:H/SI:H/SA:H"),
            List.of("SC:L/SI:L/SA:L"));
    // EQ5 has one highest severity vector per level (E:A, E:P, E:U), and E takes no part in the severity distance.

    /** The depth of each EQ level plus one, in steps of 0.1 (max_severity.js). EQ5's are not needed. */
    private static final int[] EQ1_DEPTH = {1, 4, 5};
    private static final int[] EQ2_DEPTH = {1, 2};
    private static final Map<String, Integer> EQ3_EQ6_DEPTH = Map.of("00", 7, "01", 6, "10", 8, "11", 8, "21", 10);
    private static final int[] EQ4_DEPTH = {6, 5, 4};

    /** The severity distance is counted over these metrics, in this order (cvss_score.js). */
    private static final List<String> DISTANCE_METRICS =
            List.of("AV", "PR", "UI", "AC", "AT", "VC", "VI", "VA", "SC", "SI", "SA", "CR", "IR", "AR");
    private static final Map<String, Map<String, Double>> LEVELS = Map.ofEntries(
            Map.entry("AV", Map.of("N", 0.0, "A", 0.1, "L", 0.2, "P", 0.3)),
            Map.entry("PR", Map.of("N", 0.0, "L", 0.1, "H", 0.2)),
            Map.entry("UI", Map.of("N", 0.0, "P", 0.1, "A", 0.2)),
            Map.entry("AC", Map.of("L", 0.0, "H", 0.1)),
            Map.entry("AT", Map.of("N", 0.0, "P", 0.1)),
            Map.entry("VC", Map.of("H", 0.0, "L", 0.1, "N", 0.2)),
            Map.entry("VI", Map.of("H", 0.0, "L", 0.1, "N", 0.2)),
            Map.entry("VA", Map.of("H", 0.0, "L", 0.1, "N", 0.2)),
            Map.entry("SC", Map.of("H", 0.1, "L", 0.2, "N", 0.3)),
            Map.entry("SI", Map.of("S", 0.0, "H", 0.1, "L", 0.2, "N", 0.3)),
            Map.entry("SA", Map.of("S", 0.0, "H", 0.1, "L", 0.2, "N", 0.3)),
            Map.entry("CR", Map.of("H", 0.0, "M", 0.1, "L", 0.2)),
            Map.entry("IR", Map.of("H", 0.0, "M", 0.1, "L", 0.2)),
            Map.entry("AR", Map.of("H", 0.0, "M", 0.1, "L", 0.2)));

    private static final double STEP = 0.1;

    private Cvss4() {
    }

    /**
     * The score of a "CVSS:4.0/…" vector, rounded to one decimal as the reference calculator rounds it; null when the
     * vector is not a valid CVSS v4.0 vector.
     */
    public static Double score(String vector) {
        Map<String, String> metrics = parse(vector);
        return metrics == null ? null : score(metrics);
    }

    /** The qualitative rating: CVSS v4.0 uses the scale of v3.1 (specification Table 22). 0.0 ("none") is low here. */
    public static Severity rating(double score) {
        return Cvss3.rating(score);
    }

    /** The vector's metrics, or null when it breaks a rule of specification section 7. */
    private static Map<String, String> parse(String vector) {
        if (vector == null || !vector.startsWith(PREFIX)) {
            return null;
        }
        Map<String, String> metrics = new HashMap<>();
        int next = 0;
        for (String part : vector.substring(PREFIX.length()).split("/", -1)) {
            int colon = part.indexOf(':');
            if (colon <= 0 || part.indexOf(':', colon + 1) >= 0) {
                return null;
            }
            String name = part.substring(0, colon);
            String value = part.substring(colon + 1);
            // Skip the optional metrics the vector leaves out. A missing Base metric, a metric out of order, a
            // repeated one and an unknown one each run past a Base metric or past the end.
            while (next < METRICS.size() && !METRICS.get(next).name().equals(name)) {
                if (next < BASE_METRICS) {
                    return null;
                }
                next++;
            }
            if (next == METRICS.size() || !METRICS.get(next).values().contains(value)) {
                return null;
            }
            metrics.put(name, value);
            next++;
        }
        return next < BASE_METRICS ? null : metrics;
    }

    private static double score(Map<String, String> metrics) {
        // No impact on any system: the score is 0.0, whatever the other metrics say.
        if (List.of("VC", "VI", "VA", "SC", "SI", "SA").stream().allMatch(m -> "N".equals(effective(metrics, m)))) {
            return 0.0;
        }
        int eq1 = eq1(metrics);
        int eq2 = eq2(metrics);
        int eq3 = eq3(metrics);
        int eq4 = eq4(metrics);
        int eq5 = eq5(metrics);
        int eq6 = eq6(metrics);
        double value = lookup(eq1, eq2, eq3, eq4, eq5, eq6);

        // 1a. The score of each next lower macrovector; NaN when there is none.
        double lowerEq1 = lookup(eq1 + 1, eq2, eq3, eq4, eq5, eq6);
        double lowerEq2 = lookup(eq1, eq2 + 1, eq3, eq4, eq5, eq6);
        double lowerEq3Eq6;
        if (eq3 == 0 && eq6 == 0) {
            // 00 leads to 01 and to 10: take the higher score.
            double left = lookup(eq1, eq2, eq3, eq4, eq5, eq6 + 1);
            double right = lookup(eq1, eq2, eq3 + 1, eq4, eq5, eq6);
            lowerEq3Eq6 = left > right ? left : right;
        } else if (eq3 == 1 && eq6 == 0) {
            lowerEq3Eq6 = lookup(eq1, eq2, eq3, eq4, eq5, eq6 + 1);
        } else if (eq3 == 2) {
            lowerEq3Eq6 = lookup(eq1, eq2, eq3 + 1, eq4, eq5, eq6 + 1); // 21 leads to 32, which does not exist
        } else {
            lowerEq3Eq6 = lookup(eq1, eq2, eq3 + 1, eq4, eq5, eq6); // 01 leads to 11, 11 to 21
        }
        double lowerEq4 = lookup(eq1, eq2, eq3, eq4 + 1, eq5, eq6);
        double lowerEq5 = lookup(eq1, eq2, eq3, eq4, eq5 + 1, eq6);

        // 1b. The severity distance from the first highest severity vector of the macrovector that is at least as
        // severe in every metric. When none is, the last one tried counts, as in the reference calculator.
        String eq3eq6 = "" + eq3 + eq6;
        double[] distance = null;
        for (String max : maxVectors(eq1, eq2, eq3eq6, eq4)) {
            distance = distances(metrics, max);
            boolean atLeastAsSevere = true;
            for (double d : distance) {
                atLeastAsSevere &= d >= 0;
            }
            if (atLeastAsSevere) {
                break;
            }
        }
        double distanceEq1 = distance[0] + distance[1] + distance[2];
        double distanceEq2 = distance[3] + distance[4];
        double distanceEq3Eq6 = distance[5] + distance[6] + distance[7] + distance[11] + distance[12] + distance[13];
        double distanceEq4 = distance[8] + distance[9] + distance[10];

        // 1c, 1d. Each available scoring difference, times the share of the macrovector's depth the vector is away.
        double availableEq1 = value - lowerEq1;
        double availableEq2 = value - lowerEq2;
        double availableEq3Eq6 = value - lowerEq3Eq6;
        double availableEq4 = value - lowerEq4;
        double availableEq5 = value - lowerEq5;
        int lower = 0;
        double normalizedEq1 = 0;
        double normalizedEq2 = 0;
        double normalizedEq3Eq6 = 0;
        double normalizedEq4 = 0;
        double normalizedEq5 = 0;
        if (!Double.isNaN(availableEq1)) {
            lower++;
            normalizedEq1 = availableEq1 * (distanceEq1 / (EQ1_DEPTH[eq1] * STEP));
        }
        if (!Double.isNaN(availableEq2)) {
            lower++;
            normalizedEq2 = availableEq2 * (distanceEq2 / (EQ2_DEPTH[eq2] * STEP));
        }
        if (!Double.isNaN(availableEq3Eq6)) {
            lower++;
            normalizedEq3Eq6 = availableEq3Eq6 * (distanceEq3Eq6 / (EQ3_EQ6_DEPTH.get(eq3eq6) * STEP));
        }
        if (!Double.isNaN(availableEq4)) {
            lower++;
            normalizedEq4 = availableEq4 * (distanceEq4 / (EQ4_DEPTH[eq4] * STEP));
        }
        if (!Double.isNaN(availableEq5)) {
            lower++; // EQ5's share is always 0
            normalizedEq5 = availableEq5 * 0;
        }

        // 2, 3. The macrovector's score less the mean of those, rounded to one decimal.
        double mean = lower == 0 ? 0
                : (normalizedEq1 + normalizedEq2 + normalizedEq3Eq6 + normalizedEq4 + normalizedEq5) / lower;
        value -= mean;
        value = Math.min(Math.max(value, 0.0), 10.0);
        return Math.round(value * 10) / 10.0;
    }

    /** EQ1: 0 for AV:N and PR:N and UI:N; 1 for one or two of those, without AV:P; 2 otherwise. */
    private static int eq1(Map<String, String> metrics) {
        boolean av = "N".equals(effective(metrics, "AV"));
        boolean pr = "N".equals(effective(metrics, "PR"));
        boolean ui = "N".equals(effective(metrics, "UI"));
        if (av && pr && ui) {
            return 0;
        }
        if ((av || pr || ui) && !"P".equals(effective(metrics, "AV"))) {
            return 1;
        }
        return 2;
    }

    /** EQ2: 0 for AC:L and AT:N, else 1. */
    private static int eq2(Map<String, String> metrics) {
        return "L".equals(effective(metrics, "AC")) && "N".equals(effective(metrics, "AT")) ? 0 : 1;
    }

    /** EQ3: 0 for VC:H and VI:H; 1 for any other High impact on the vulnerable system; 2 for none. */
    private static int eq3(Map<String, String> metrics) {
        boolean vc = "H".equals(effective(metrics, "VC"));
        boolean vi = "H".equals(effective(metrics, "VI"));
        boolean va = "H".equals(effective(metrics, "VA"));
        if (vc && vi) {
            return 0;
        }
        return vc || vi || va ? 1 : 2;
    }

    /** EQ4: 0 for MSI:S or MSA:S; 1 for a High impact on a subsequent system; 2 otherwise. */
    private static int eq4(Map<String, String> metrics) {
        if ("S".equals(effective(metrics, "MSI")) || "S".equals(effective(metrics, "MSA"))) {
            return 0;
        }
        boolean high = "H".equals(effective(metrics, "SC")) || "H".equals(effective(metrics, "SI"))
                || "H".equals(effective(metrics, "SA"));
        return high ? 1 : 2;
    }

    /** EQ5: 0 for E:A (and E:X), 1 for E:P, 2 for E:U. */
    private static int eq5(Map<String, String> metrics) {
        return switch (effective(metrics, "E")) {
            case "P" -> 1;
            case "U" -> 2;
            default -> 0;
        };
    }

    /** EQ6: 0 when a High requirement meets a High impact on the vulnerable system, else 1. */
    private static int eq6(Map<String, String> metrics) {
        boolean c = "H".equals(effective(metrics, "CR")) && "H".equals(effective(metrics, "VC"));
        boolean i = "H".equals(effective(metrics, "IR")) && "H".equals(effective(metrics, "VI"));
        boolean a = "H".equals(effective(metrics, "AR")) && "H".equals(effective(metrics, "VA"));
        return c || i || a ? 0 : 1;
    }

    /**
     * The value a metric counts with (cvss_score.js, function m): E:X counts as E:A, and CR, IR and AR:X as High;
     * a Modified Base metric that is set replaces its Base metric.
     */
    private static String effective(Map<String, String> metrics, String metric) {
        String selected = metrics.getOrDefault(metric, "X");
        if ("X".equals(selected)) {
            if (metric.equals("E")) {
                return "A";
            }
            if (metric.equals("CR") || metric.equals("IR") || metric.equals("AR")) {
                return "H";
            }
        }
        String modified = metrics.get("M" + metric);
        return modified != null && !"X".equals(modified) ? modified : selected;
    }

    /** The highest severity vectors of the macrovector, combined in the reference calculator's order. */
    private static List<String> maxVectors(int eq1, int eq2, String eq3eq6, int eq4) {
        List<String> vectors = new ArrayList<>();
        for (String a : EQ1_MAXES.get(eq1)) {
            for (String b : EQ2_MAXES.get(eq2)) {
                for (String c : EQ3_EQ6_MAXES.get(eq3eq6)) {
                    for (String d : EQ4_MAXES.get(eq4)) {
                        vectors.add(a + "/" + b + "/" + c + "/" + d);
                    }
                }
            }
        }
        return vectors;
    }

    /** The severity distance of each of {@link #DISTANCE_METRICS} from a highest severity vector. */
    private static double[] distances(Map<String, String> metrics, String maxVector) {
        Map<String, String> max = new HashMap<>();
        for (String part : maxVector.split("/")) {
            max.put(part.substring(0, part.indexOf(':')), part.substring(part.indexOf(':') + 1));
        }
        double[] distance = new double[DISTANCE_METRICS.size()];
        for (int i = 0; i < distance.length; i++) {
            String metric = DISTANCE_METRICS.get(i);
            Map<String, Double> levels = LEVELS.get(metric);
            distance[i] = levels.get(effective(metrics, metric)) - levels.get(max.get(metric));
        }
        return distance;
    }

    private static double lookup(int eq1, int eq2, int eq3, int eq4, int eq5, int eq6) {
        return LOOKUP.getOrDefault("" + eq1 + eq2 + eq3 + eq4 + eq5 + eq6, Double.NaN);
    }

    private static Map<String, Double> lookup(String table) {
        Map<String, Double> lookup = new HashMap<>();
        for (String entry : table.trim().split("\\s+")) {
            int equals = entry.indexOf('=');
            lookup.put(entry.substring(0, equals), Double.parseDouble(entry.substring(equals + 1)));
        }
        return Map.copyOf(lookup);
    }

    private static List<Metric> metrics(String... namesAndValues) {
        List<Metric> metrics = new ArrayList<>();
        for (int i = 0; i < namesAndValues.length; i += 2) {
            metrics.add(new Metric(namesAndValues[i], List.of(namesAndValues[i + 1].split(" "))));
        }
        return List.copyOf(metrics);
    }

    private record Metric(String name, List<String> values) {
    }
}
