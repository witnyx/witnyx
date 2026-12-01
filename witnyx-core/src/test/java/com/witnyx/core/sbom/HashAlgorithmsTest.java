package com.witnyx.core.sbom;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import static org.assertj.core.api.Assertions.assertThat;

class HashAlgorithmsTest {

    @ParameterizedTest
    @CsvSource({
            "SHA-512, SHA-512",
            "SHA512, SHA-512",
            "sha256, SHA-256",
            "SHA_1, SHA-1",
            "SHA3-256, SHA3-256",
            "MD5, MD5"})
    void normalizesAlgorithmNames(String input, String expected) {
        assertThat(HashAlgorithms.normalize(input)).isEqualTo(expected);
    }
}
