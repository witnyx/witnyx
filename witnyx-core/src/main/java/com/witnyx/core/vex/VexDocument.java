package com.witnyx.core.vex;

import java.util.List;

/**
 * A supplier's VEX document as {@link VexReader} reads it: its format, ID and author, and one {@link VexClaim} for
 * each vulnerability and component it makes a statement about (Plan X3).
 *
 * @param id     the document's ID: OpenVEX {@code @id}, CycloneDX {@code serialNumber}; null when it has none
 * @param author who issued it: OpenVEX {@code author}; for CycloneDX the manufacturer, supplier or first author
 *               in {@code metadata}; null when it names none
 */
public record VexDocument(Format format, String id, String author, List<VexClaim> claims) {

    public VexDocument {
        claims = List.copyOf(claims);
    }

    /** The two formats {@code witnyx vex import} reads. */
    public enum Format {
        OPENVEX("openvex", "OpenVEX"),
        CYCLONEDX("cyclonedx", "CycloneDX VEX");

        private final String id;
        private final String label;

        Format(String id, String label) {
            this.id = id;
            this.label = label;
        }

        /** How the JSON summary names the format: {@code openvex} or {@code cyclonedx}. */
        public String id() {
            return id;
        }

        /** How people read it: {@code OpenVEX} or {@code CycloneDX VEX}. */
        public String label() {
            return label;
        }
    }
}
