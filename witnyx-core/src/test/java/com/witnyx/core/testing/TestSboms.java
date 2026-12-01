package com.witnyx.core.testing;

import com.witnyx.core.sbom.Sbom;
import com.witnyx.core.sbom.SbomFacts;
import com.witnyx.core.sbom.SbomLoader;

import java.nio.charset.StandardCharsets;

/** SBOMs for tests, read the way SbomLoader reads a file named "bom". */
public final class TestSboms {

    /** SHA-512 of the empty string, used by every fixture that needs a well-formed SHA-512. */
    public static final String HASH = "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce"
            + "47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e";

    private TestSboms() {
    }

    /** An SBOM given as text. */
    public static Sbom sbom(String document) {
        return new SbomLoader().load(document.getBytes(StandardCharsets.UTF_8), "bom");
    }

    /** The facts of an SBOM given as text. */
    public static SbomFacts factsOf(String document) {
        return sbom(document).facts();
    }

    /** The facts of an SBOM on the class path, e.g. "/sboms/bsi-complete-1.6.json". */
    public static SbomFacts facts(String resource) {
        return factsOf(TestResources.text(resource));
    }
}
