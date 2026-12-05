package com.witnyx.core.report;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonPropertyOrder;
import com.witnyx.core.checks.disclosure.DisclosureResult;
import com.witnyx.core.checks.quality.QualityResult;

import java.util.List;

/**
 * The versioned report contract (spec §10.3). {@code checkedAt} is an ISO-8601 UTC instant. {@code quality} is null
 * (and left out of the JSON) when the SBOM's quality was not assessed; {@code disclosure} is null when no repository
 * was checked; {@code supportPeriod} is null when no support period was declared (Plan X6).
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
@JsonPropertyOrder({"schema", "tool", "checkedAt", "caller", "product", "sbom", "result", "summary", "supportPeriod",
        "quality", "disclosure", "findings", "dataSources", "nextActions", "regulatoryNote", "agentNotes"})
public record Report(String schema, ToolInfo tool, String checkedAt, Caller caller, ProductInfo product, SbomInfo sbom,
                     Result result, Summary summary, QualityResult quality, DisclosureResult disclosure,
                     List<Finding> findings, List<DataSourceStatus> dataSources, List<String> nextActions,
                     RegulatoryNote regulatoryNote, List<String> agentNotes, SupportPeriod supportPeriod) {

    public static final String SCHEMA = "https://witnyx.dev/schemas/report/v1.json";

    public Report {
        findings = List.copyOf(findings);
        dataSources = List.copyOf(dataSources);
        nextActions = List.copyOf(nextActions);
        agentNotes = agentNotes == null ? List.of() : List.copyOf(agentNotes);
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
