package com.witnyx.core.policy;

import com.witnyx.core.report.Finding;
import com.witnyx.core.report.FindingKind;
import com.witnyx.core.report.FindingStatus;
import com.witnyx.core.report.ReportFindings;
import com.witnyx.core.report.Severity;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;

/**
 * Decides which fail-on rules a run triggers (spec §8.1). Only findings assessed as not affected are excluded;
 * pending review still counts. {@code quality:<min %>} triggers when the EU legal minimum fails or the completeness
 * score is below the minimum. Rules are reported in declaration order ({@link FailOnRule.Kind}).
 */
public final class FailOnPolicy {

    private FailOnPolicy() {
    }

    /** A finding counts unless it was assessed as not affected. */
    public static boolean isUnresolved(Finding f) {
        return f.status() != FindingStatus.NOT_AFFECTED;
    }

    /** Evaluates without a quality result: quality rules never trigger. */
    public static List<String> evaluate(Set<FailOnRule> rules, List<Finding> findings) {
        return evaluate(rules, findings, null);
    }

    /** @param quality the SBOM quality result, or null when it was not assessed (quality rules then never trigger) */
    public static List<String> evaluate(Set<FailOnRule> rules, List<Finding> findings, QualityVerdict quality) {
        List<String> triggered = new ArrayList<>();
        for (FailOnRule rule : new TreeSet<>(rules)) {
            boolean hit = rule.kind() == FailOnRule.Kind.QUALITY
                    ? qualityTriggers(rule, quality)
                    : findings.stream().filter(FailOnPolicy::isUnresolved).anyMatch(f -> triggers(rule, f));
            if (hit) {
                triggered.add(rule.id());
            }
        }
        return triggered;
    }

    /** Whether one unresolved finding meets one rule. Quality rules are decided by the quality result instead. */
    static boolean triggers(FailOnRule rule, Finding f) {
        boolean vulnerability = f.kind() == FindingKind.EXPLOITED || f.kind() == FindingKind.VULNERABILITY;
        return switch (rule.kind()) {
            // A known malicious package fails the same rule (Plan N1): no rule value of its own, so no schema change.
            case EXPLOITED -> f.kind() == FindingKind.EXPLOITED || ReportFindings.isMalicious(f);
            case CRITICAL -> vulnerability && f.severity() == Severity.CRITICAL;
            case HIGH -> vulnerability && (f.severity() == Severity.CRITICAL || f.severity() == Severity.HIGH);
            case EOL -> ReportFindings.isPastEndOfLife(f);
            case QUALITY, NONE -> false;
        };
    }

    /** Whether the quality result fails a {@code quality:<min %>} rule. */
    static boolean qualityTriggers(FailOnRule rule, QualityVerdict quality) {
        return quality != null && (!quality.euMinimumPass() || quality.score() < rule.minimum());
    }
}
