package com.witnyx.core.sbom;

import java.util.List;
import java.util.Objects;

/**
 * What an SBOM says at the locations BSI TR-03183-2 names (the R1 check in
 * docs/spikes/2026-11-14-r1-bsi-tr-03183-2.md). Values are raw and trimmed; nothing is judged here, so the quality
 * rules can be written once for every format.
 *
 * @param timestamp               when the SBOM data was compiled; null when absent
 * @param creators                SBOM creator values at the TR location: CycloneDX 1.6 metadata.manufacturer contact
 *                                emails, then its urls; SPDX: the contact of each Person/Organization creator
 * @param creatorFallbacks        CycloneDX metadata.authors[].email
 * @param serialNumber            CycloneDX serialNumber or SPDX documentNamespace; null when absent
 * @param containsVulnerabilities CycloneDX vulnerabilities, at the top level or inside a composition
 * @param components              the product first when the SBOM names one, then every other component in document
 *                                order (nested ones included; tools and pedigree excluded)
 * @param tools                   the tools that made the SBOM, in document order: CycloneDX metadata.tools (the 1.4
 *                                array, or tools.components from 1.5 on; services are not tools) or the SPDX "Tool:"
 *                                creators
 */
public record SbomFacts(String timestamp, List<String> creators, List<String> creatorFallbacks,
                        String serialNumber, boolean containsVulnerabilities, List<ComponentFacts> components,
                        List<Tool> tools) {

    /**
     * A tool that made the SBOM, as the SBOM names it (Plan 3B ruling 21). Values are raw and trimmed; null when
     * absent.
     *
     * @param vendor  the tool's vendor (the CycloneDX 1.4 form)
     * @param group   the tool's group (the CycloneDX 1.5 form)
     * @param name    the tool's name; never null
     * @param version the tool's version; for SPDX, the part of "Tool: name-version" after the last "-". A version
     *                longer than {@link #MAX_VERSION_LENGTH} characters is left out (Plan 4A ruling 12): the report
     *                shows it, and no real version is that long.
     */
    public record Tool(String vendor, String group, String name, String version) {

        /** The longest tool version kept. */
        public static final int MAX_VERSION_LENGTH = 128;

        public Tool {
            Objects.requireNonNull(name, "name");
            if (version != null && version.length() > MAX_VERSION_LENGTH) {
                version = null;
            }
        }
    }

    public SbomFacts {
        creators = creators == null ? List.of() : List.copyOf(creators);
        creatorFallbacks = creatorFallbacks == null ? List.of() : List.copyOf(creatorFallbacks);
        components = components == null ? List.of() : List.copyOf(components);
        tools = tools == null ? List.of() : List.copyOf(tools);
    }
}
