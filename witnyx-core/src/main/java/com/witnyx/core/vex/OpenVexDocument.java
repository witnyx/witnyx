package com.witnyx.core.vex;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.annotation.JsonPropertyOrder;

import java.util.List;

/**
 * An OpenVEX v0.2.0 document as {@code witnyx vex export} writes it (Plan X3; the OpenVEX specification and JSON
 * Schema in github.com/openvex/spec, checked on 2026-12-04). Only the fields Witnyx fills in are modelled.
 *
 * @param context    always {@link OpenVexExport#CONTEXT}
 * @param id         the document's IRI
 * @param author     who speaks for the product: the {@code --author} value
 * @param timestamp  when the document was issued, in UTC to the second
 * @param version    always 1: each export is a new document with its own ID
 * @param tooling    the Witnyx version that wrote it
 * @param statements at least one, as the OpenVEX schema requires
 */
@JsonPropertyOrder({"@context", "@id", "author", "timestamp", "version", "tooling", "statements"})
public record OpenVexDocument(@JsonProperty("@context") String context, @JsonProperty("@id") String id,
                              String author, String timestamp, int version, String tooling,
                              List<Statement> statements) {

    public OpenVexDocument {
        statements = List.copyOf(statements);
    }

    /**
     * One {@code not_affected} statement: the vulnerability, the product with the components that hold it as
     * subcomponents, the justification and, when the entry has a note, the impact statement.
     *
     * @param timestamp when a person approved the assessment: its {@code approvedOn}, at 00:00 UTC
     */
    @JsonInclude(JsonInclude.Include.NON_NULL)
    @JsonPropertyOrder({"vulnerability", "timestamp", "products", "status", "justification", "impact_statement"})
    public record Statement(Vulnerability vulnerability, String timestamp, List<Product> products, String status,
                            String justification, @JsonProperty("impact_statement") String impactStatement) {

        public Statement {
            products = List.copyOf(products);
        }
    }

    /** The vulnerability, by the ID the entry names. */
    public record Vulnerability(String name) {
    }

    /** The product, by its package URL or another IRI, with the SBOM components the statement is about. */
    @JsonPropertyOrder({"@id", "subcomponents"})
    public record Product(@JsonProperty("@id") String id, List<Subcomponent> subcomponents) {

        public Product {
            subcomponents = List.copyOf(subcomponents);
        }
    }

    /** One SBOM component, by its package URL. */
    public record Subcomponent(@JsonProperty("@id") String id) {
    }
}
