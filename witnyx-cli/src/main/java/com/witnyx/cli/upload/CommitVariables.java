package com.witnyx.cli.upload;

import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;

/**
 * Finds the commit of the build in the variables that CI systems set (Plan U ruling 10), so the upload names the
 * commit without the pipeline repeating it. The commit is optional in the contract, so nothing here fails the run.
 *
 * <p>A variable that is set but is not a commit is skipped with a note that names the variable and never its value:
 * the value comes from the environment, and a generic variable such as {@code GIT_COMMIT} may hold anything. The
 * search then goes on to the next name. A blank variable is skipped without a note, because many CI systems set
 * variables to the empty string.
 */
public final class CommitVariables {

    /** The variables, in the order they are tried: GitHub Actions, GitLab CI and Woodpecker, Bitbucket Pipelines,
     * CircleCI, Buildkite, Azure Pipelines, Jenkins (Git plugin), Travis CI, Drone, AWS CodeBuild and Semaphore. */
    public static final List<String> NAMES = List.of("GITHUB_SHA", "CI_COMMIT_SHA", "BITBUCKET_COMMIT",
            "CIRCLE_SHA1", "BUILDKITE_COMMIT", "BUILD_SOURCEVERSION", "GIT_COMMIT", "TRAVIS_COMMIT",
            "DRONE_COMMIT_SHA", "CODEBUILD_RESOLVED_SOURCE_VERSION", "SEMAPHORE_GIT_SHA");

    /** The commit, lower-cased, and the name of the variable it came from. */
    public record Found(String commit, String variable) {
    }

    private CommitVariables() {
    }

    /**
     * The first variable in {@link #NAMES} order that is set, not blank and a commit. Adds one note to {@code notes}
     * for each set variable that is skipped because its value is not a commit.
     */
    public static Optional<Found> find(Map<String, String> variables, List<String> notes) {
        for (String name : NAMES) {
            String value = variables.get(name);
            if (value == null || value.isBlank()) {
                continue;
            }
            String commit = clean(value);
            if (UploadRules.COMMIT.matcher(commit).matches()) {
                return Optional.of(new Found(commit, name));
            }
            notes.add(name + " is set but is not a commit (7 to 64 hexadecimal characters), so it was not used.");
        }
        return Optional.empty();
    }

    /** White space removed from both ends, then lower-cased: the form the contract's pattern is checked against. */
    static String clean(String value) {
        return value.strip().toLowerCase(Locale.ROOT);
    }
}
