package com.witnyx.core.report;

import com.fasterxml.jackson.annotation.JsonIgnore;
import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonPropertyOrder;
import com.witnyx.core.checks.disclosure.DisclosureResult;
import com.witnyx.core.checks.quality.QualityResult;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * The versioned report contract (spec §10.3). {@code checkedAt} is an ISO-8601 UTC instant. {@code quality} is null
 * (and left out of the JSON) when the SBOM's quality was not assessed; {@code disclosure} is null when no repository
 * was checked; {@code supportPeriod} is null when no support period was declared (Plan X6). {@code repoDir} is the
 * repository folder as given, which {@code fix.files} are relative to, or null when no repository was checked (issue
 * #8).
 * {@code nextActionsByFinding} says which findings each next action is about, for {@link #nextActionsAbout}; it is
 * not part of the JSON, whose {@code nextActions} stay plain steps (issue #9).
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
@JsonPropertyOrder({"schema", "tool", "checkedAt", "caller", "product", "sbom", "repoDir", "result", "summary",
        "supportPeriod",
        "quality", "disclosure", "findings", "dataSources", "nextActions", "regulatoryNote", "agentNotes"})
public record Report(String schema, ToolInfo tool, String checkedAt, Caller caller, ProductInfo product, SbomInfo sbom,
                     Result result, Summary summary, QualityResult quality, DisclosureResult disclosure,
                     List<Finding> findings, List<DataSourceStatus> dataSources, List<String> nextActions,
                     RegulatoryNote regulatoryNote, List<String> agentNotes, SupportPeriod supportPeriod,
                     String repoDir, @JsonIgnore Map<FindingKey, List<String>> nextActionsByFinding) {

    public static final String SCHEMA = "https://witnyx.dev/schemas/report/v1.json";

    public Report {
        findings = List.copyOf(findings);
        dataSources = List.copyOf(dataSources);
        nextActions = List.copyOf(nextActions);
        agentNotes = agentNotes == null ? List.of() : List.copyOf(agentNotes);
        Map<FindingKey, List<String>> linked = new LinkedHashMap<>();
        if (nextActionsByFinding != null) {
            nextActionsByFinding.forEach((key, actions) -> linked.put(key, List.copyOf(actions)));
        }
        nextActionsByFinding = Collections.unmodifiableMap(linked);
    }

    /** A report with no repository folder whose next actions are linked to no finding: writer tests. */
    public Report(String schema, ToolInfo tool, String checkedAt, Caller caller, ProductInfo product, SbomInfo sbom,
                  Result result, Summary summary, QualityResult quality, DisclosureResult disclosure,
                  List<Finding> findings, List<DataSourceStatus> dataSources, List<String> nextActions,
                  RegulatoryNote regulatoryNote, List<String> agentNotes, SupportPeriod supportPeriod) {
        this(schema, tool, checkedAt, caller, product, sbom, result, summary, quality, disclosure, findings,
                dataSources, nextActions, regulatoryNote, agentNotes, supportPeriod, null, Map.of());
    }

    /**
     * The next actions about {@code finding}, in their order in {@link #nextActions}: the ones the check linked to its
     * ID and component. A finding without a component, such as a missing SECURITY.md, has its own; two components
     * with the same name keep theirs apart; a word in a step's text matches nothing.
     */
    public List<String> nextActionsAbout(Finding finding) {
        List<String> linked = nextActionsByFinding.getOrDefault(FindingKey.of(finding), List.of());
        return nextActions.stream().filter(linked::contains).toList();
    }

    /**
     * What links a next action to a finding: its ID and its component, which is null for a finding about the SBOM or
     * the repository.
     */
    public record FindingKey(String id, ComponentRef component) {

        public FindingKey {
            Objects.requireNonNull(id, "id");
        }

        public static FindingKey of(Finding finding) {
            return new FindingKey(finding.id(), finding.component());
        }
    }

    /** A report with no support period declared. */
    public Report(String schema, ToolInfo tool, String checkedAt, Caller caller, ProductInfo product, SbomInfo sbom,
                  Result result, Summary summary, QualityResult quality, DisclosureResult disclosure,
                  List<Finding> findings, List<DataSourceStatus> dataSources, List<String> nextActions,
                  RegulatoryNote regulatoryNote, List<String> agentNotes) {
        this(schema, tool, checkedAt, caller, product, sbom, result, summary, quality, disclosure, findings,
                dataSources, nextActions, regulatoryNote, agentNotes, null);
    }

    /** A report without quality or disclosure sections (writer tests and older callers). */
    public Report(String schema, ToolInfo tool, String checkedAt, Caller caller, ProductInfo product, SbomInfo sbom,
                  Result result, Summary summary, List<Finding> findings, List<DataSourceStatus> dataSources,
                  List<String> nextActions, RegulatoryNote regulatoryNote, List<String> agentNotes) {
        this(schema, tool, checkedAt, caller, product, sbom, result, summary, null, null, findings, dataSources,
                nextActions, regulatoryNote, agentNotes);
    }

    /** A report without a disclosure section. */
    public Report(String schema, ToolInfo tool, String checkedAt, Caller caller, ProductInfo product, SbomInfo sbom,
                  Result result, Summary summary, QualityResult quality, List<Finding> findings,
                  List<DataSourceStatus> dataSources, List<String> nextActions, RegulatoryNote regulatoryNote,
                  List<String> agentNotes) {
        this(schema, tool, checkedAt, caller, product, sbom, result, summary, quality, null, findings, dataSources,
                nextActions, regulatoryNote, agentNotes);
    }
}
