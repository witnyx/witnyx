package com.witnyx.core.checks;

import com.witnyx.core.report.Severity;

import java.util.HashMap;
import java.util.Map;

/** CVSS v3.0 and v3.1 base scores, using the v3.1 formulas (FIRST CVSS v3.1 specification, section 7). */
public final class Cvss3 {

    private static final Map<String, Double> ATTACK_VECTOR = Map.of("N", 0.85, "A", 0.62, "L", 0.55, "P", 0.2);
    private static final Map<String, Double> ATTACK_COMPLEXITY = Map.of("L", 0.77, "H", 0.44);
    private static final Map<String, Double> USER_INTERACTION = Map.of("N", 0.85, "R", 0.62);
    private static final Map<String, Double> PRIVILEGES_UNCHANGED = Map.of("N", 0.85, "L", 0.62, "H", 0.27);
    private static final Map<String, Double> PRIVILEGES_CHANGED = Map.of("N", 0.85, "L", 0.68, "H", 0.5);
    private static final Map<String, Double> IMPACT = Map.of("H", 0.56, "L", 0.22, "N", 0.0);

    private Cvss3() {
    }

    /** The base score of a "CVSS:3.0/…" or "CVSS:3.1/…" vector; null when the vector cannot be scored. */
    public static Double baseScore(String vector) {
        if (vector == null || !(vector.startsWith("CVSS:3.0/") || vector.startsWith("CVSS:3.1/"))) {
            return null;
        }
        Map<String, String> metrics = new HashMap<>();
        for (String part : vector.substring("CVSS:3.x/".length()).split("/")) {
            int colon = part.indexOf(':');
            if (colon <= 0) {
                return null;
            }
            metrics.putIfAbsent(part.substring(0, colon), part.substring(colon + 1));
        }
        String scope = metrics.get("S");
        if (!"U".equals(scope) && !"C".equals(scope)) {
            return null;
        }
        boolean changed = "C".equals(scope);
        Double av = weight(metrics, "AV", ATTACK_VECTOR);
        Double ac = weight(metrics, "AC", ATTACK_COMPLEXITY);
        Double ui = weight(metrics, "UI", USER_INTERACTION);
        Double pr = weight(metrics, "PR", changed ? PRIVILEGES_CHANGED : PRIVILEGES_UNCHANGED);
        Double c = weight(metrics, "C", IMPACT);
        Double i = weight(metrics, "I", IMPACT);
        Double a = weight(metrics, "A", IMPACT);
        if (av == null || ac == null || ui == null || pr == null || c == null || i == null || a == null) {
            return null;
        }
        double iss = 1 - (1 - c) * (1 - i) * (1 - a);
        double impact = changed ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15) : 6.42 * iss;
        if (impact <= 0) {
            return 0.0;
        }
        double exploitability = 8.22 * av * ac * pr * ui;
        return changed
                ? roundUp(Math.min(1.08 * (impact + exploitability), 10))
                : roundUp(Math.min(impact + exploitability, 10));
    }

    /** The qualitative rating (CVSS v3.1 section 5). A score of 0.0 ("none") is reported as low. */
    public static Severity rating(double score) {
        if (score >= 9.0) {
            return Severity.CRITICAL;
        }
        if (score >= 7.0) {
            return Severity.HIGH;
        }
        if (score >= 4.0) {
            return Severity.MEDIUM;
        }
        return Severity.LOW;
    }

    private static Double weight(Map<String, String> metrics, String metric, Map<String, Double> weights) {
        String value = metrics.get(metric);
        return value == null ? null : weights.get(value);
    }

    /** CVSS v3.1 Roundup: the smallest one-decimal number equal to or higher than the input, free of float noise. */
    static double roundUp(double input) {
        long scaled = Math.round(input * 100_000);
        if (scaled % 10_000 == 0) {
            return scaled / 100_000.0;
        }
        return (Math.floor(scaled / 10_000.0) + 1) / 10.0;
    }
}
