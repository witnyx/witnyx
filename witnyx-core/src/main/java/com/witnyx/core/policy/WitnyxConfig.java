package com.witnyx.core.policy;

import java.net.URI;
import java.util.List;
import java.util.Set;

/**
 * The validated content of .witnyx.yml (spec §8.3). Flags given on the command line win over these values.
 *
 * @param failOn         the raw failOn values, or null when the file does not set them
 * @param product        product name and version overrides, or null
 * @param securityTxtUrl where to fetch security.txt, or null
 * @param notAffected    "not affected" assessments in file order; never null
 * @param source         how the file is named in messages: the --config value as given, or ".witnyx.yml" for
 *                       the file at the repository root; null when there is no file or the config was built in code
 */
public record WitnyxConfig(List<String> failOn, ProductOverride product, URI securityTxtUrl,
                                List<NotAffectedEntry> notAffected, String source) {

    /** No file. */
    public static final WitnyxConfig EMPTY = new WitnyxConfig(null, null, null, List.of(), null);

    public WitnyxConfig {
        failOn = failOn == null ? null : List.copyOf(failOn);
        notAffected = notAffected == null ? List.of() : List.copyOf(notAffected);
    }

    /** A config built in code, not read from a file. */
    public WitnyxConfig(List<String> failOn, ProductOverride product, URI securityTxtUrl,
                             List<NotAffectedEntry> notAffected) {
        this(failOn, product, securityTxtUrl, notAffected, null);
    }

    /** A copy with another product; --product-name and --product-version use it (Plan 3A ruling 17). */
    public WitnyxConfig withProduct(ProductOverride override) {
        return new WitnyxConfig(failOn, override, securityTxtUrl, notAffected, source);
    }

    /** A copy that names its file differently in messages; ConfigLoader uses it for the file at the repository root. */
    public WitnyxConfig withSource(String source) {
        return new WitnyxConfig(failOn, product, securityTxtUrl, notAffected, source);
    }

    /** The failOn rules, or null when the file does not set them. {@link ConfigLoader} has already validated them. */
    public Set<FailOnRule> failOnRules() {
        return failOn == null ? null : FailOnRule.parse(failOn, "failOn");
    }
}
