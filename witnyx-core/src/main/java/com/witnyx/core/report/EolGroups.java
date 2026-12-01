package com.witnyx.core.report;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.function.UnaryOperator;
import java.util.stream.Collectors;

/**
 * End-of-life findings grouped per product and release cycle (Plan 3A ruling 8), for the text and Markdown
 * writers: a Spring application gets one line for Spring Framework 6.0, not one line per artifact. JSON and SARIF
 * keep one finding per component, because each component is its own evidence.
 */
public final class EolGroups {

    /** How many manifest files a group's upgrade hint names, as for one finding (ruling 10). */
    private static final int FILES_SHOWN = 5;

    /** The findings of one product and cycle, in report order. {@code product} is the product's display name. */
    public record EolGroup(String product, String productId, String cycle, List<Finding> findings) {
        public EolGroup {
            findings = List.copyOf(findings);
        }

        /**
         * The group's upgrade hint: the first finding's fix, naming the distinct union of the group's
         * {@code fix.files} in finding order, at most five, so a file of another module does not vanish
         * (ruling 8). Null when the first finding has no fix. Both writers print the group's hint from it.
         */
        public Fix fix() {
            Fix first = findings.getFirst().fix();
            if (first == null) {
                return null;
            }
            List<String> files = findings.stream()
                    .map(Finding::fix)
                    .filter(Objects::nonNull)
                    .flatMap(fix -> fix.files().stream())
                    .distinct()
                    .limit(FILES_SHOWN)
                    .toList();
            return new Fix(first.action(), first.to(), files);
        }
    }

    private EolGroups() {
    }

    /**
     * The group's sentence without its component list, for the text and Markdown writers: "Spring Framework 6.0
     * reached end of life on 2024-06-30 -> upgrade to 7.0.10 in pom.xml". Our words are plain; each outside value
     * (the product and cycle, the dates, the version and the files) passes through {@code escape}, the writer's
     * own. {@code arrow} is the writer's "->" or "→". The first finding decides the wording: HIGH is past end of
     * life, anything else reaches it on a date. The writer appends its own component list.
     */
    public static String sentence(EolGroup group, UnaryOperator<String> escape, String arrow) {
        Finding first = group.findings().getFirst();
        StringBuilder s = new StringBuilder(escape.apply(group.product() + " " + group.cycle()));
        Object eolFrom = first.details().get("eolFrom");
        if (first.severity() == Severity.HIGH) {
            s.append(eolFrom != null
                    ? " reached end of life on " + escape.apply(String.valueOf(eolFrom))
                    : " is past end of life (date not published)");
            Object extended = first.details().get("extendedSupportUntil");
            if (extended != null) {
                s.append("; paid extended support until ").append(escape.apply(String.valueOf(extended)));
            }
            // The group's fix names the manifest files of all its components (ruling 8), not only the first's.
            Fix fix = group.fix();
            if (fix == null || fix.to() == null) {
                s.append(' ').append(arrow).append(" no supported release listed");
            } else {
                String files = fix.files().stream().map(escape).collect(Collectors.joining(", "));
                s.append(' ').append(arrow).append(" upgrade to ").append(escape.apply(fix.to()))
                        .append(files.isEmpty() ? "" : " in " + files);
            }
        } else {
            s.append(" reaches end of life on ").append(escape.apply(String.valueOf(eolFrom)));
        }
        return s.toString();
    }

    /** Groups on the details {@code productId} and {@code cycle}, in the order each group is first seen. */
    public static List<EolGroup> of(List<Finding> eolFindings) {
        Map<List<String>, List<Finding>> groups = new LinkedHashMap<>();
        for (Finding f : eolFindings) {
            groups.computeIfAbsent(List.of(detail(f, "productId"), detail(f, "cycle")), k -> new ArrayList<>()).add(f);
        }
        List<EolGroup> out = new ArrayList<>(groups.size());
        for (List<Finding> findings : groups.values()) {
            Finding first = findings.getFirst();
            out.add(new EolGroup(detail(first, "product"), detail(first, "productId"), detail(first, "cycle"),
                    findings));
        }
        return List.copyOf(out);
    }

    private static String detail(Finding f, String key) {
        return String.valueOf(f.details().get(key));
    }
}
