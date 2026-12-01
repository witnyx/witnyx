package com.witnyx.core.report;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class DataSourceStatusTest {

    @Test
    void flagsRequiredAndOptionalSources() {
        assertThat(DataSourceStatus.required("osv", "ok", null, null).required()).isTrue();
        assertThat(DataSourceStatus.optional("enisa-euvd", "ok", null, null).required()).isFalse();
        assertThat(DataSourceStatus.optional("enisa-euvd", "cached", 5L, null).ageHours()).isEqualTo(5L);
    }

    @Test
    void storesABlankMessageAsNull() {
        assertThat(DataSourceStatus.required("osv", "error", null, "  ").message()).isNull();
        assertThat(DataSourceStatus.optional("security-txt", "error", null, "").message()).isNull();
        assertThat(DataSourceStatus.optional("security-txt", "error", null, "HTTP 500").message()).isEqualTo("HTTP 500");
    }

    @Test
    void aCachedCopyOrAnOptionalSourceThatIsNotOkIsWorthANote() {
        assertThat(DataSourceStatus.required("cisa-kev", "cached", 30L, null).worthNoting()).isTrue();
        assertThat(DataSourceStatus.optional("enisa-euvd", "error", null, "HTTP 503").worthNoting()).isTrue();
        assertThat(DataSourceStatus.optional("security-txt", "skipped", null, "offline mode").worthNoting()).isTrue();
        assertThat(DataSourceStatus.optional("endoflife-date", "ok", null, null).worthNoting()).isFalse();
        assertThat(DataSourceStatus.required("osv", "ok", null, null).worthNoting()).isFalse();
        // A required source that failed makes the run incomplete: the headline names it, not a note.
        assertThat(DataSourceStatus.required("osv", "error", null, "HTTP 503").worthNoting()).isFalse();
    }
}
