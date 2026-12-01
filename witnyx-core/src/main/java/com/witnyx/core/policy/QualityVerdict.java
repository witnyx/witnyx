package com.witnyx.core.policy;

/**
 * What {@code --fail-on quality:<min %>} needs from the SBOM quality check: whether the EU legal minimum passed,
 * and the completeness score from 0 to 100 (spec §7.3, §8.1).
 */
public record QualityVerdict(boolean euMinimumPass, int score) {

    public QualityVerdict {
        if (score < 0 || score > 100) {
            throw new IllegalArgumentException("score must be from 0 to 100, was " + score);
        }
    }
}
