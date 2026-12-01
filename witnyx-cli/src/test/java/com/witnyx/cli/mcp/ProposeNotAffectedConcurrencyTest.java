package com.witnyx.cli.mcp;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.witnyx.cli.FeedUrls;
import com.witnyx.core.policy.ConfigLoader;
import com.witnyx.core.policy.NotAffectedEntry;
import io.modelcontextprotocol.spec.McpSchema;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The SDK runs tool handlers on a thread pool, so an agent's parallel calls overlap. Every call that says
 * "written" must be in the file.
 */
class ProposeNotAffectedConcurrencyTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final LocalDate TODAY = LocalDate.now(ZoneOffset.UTC);
    private static final int CALLS = 16;

    @TempDir
    Path dir;

    private static Map<String, Object> arguments(String id) {
        Map<String, Object> arguments = new HashMap<>();
        arguments.put("id", id);
        arguments.put("component", "pkg:maven/org.example/lib");
        arguments.put("justification", "component_not_present");
        arguments.put("assessedBy", "test-agent (agent)");
        arguments.put("expires", TODAY.plusMonths(6).toString());
        return arguments;
    }

    /** Runs all calls at once, released by one latch, and returns their results. */
    private static List<McpSchema.CallToolResult> callTogether(ProposeNotAffectedTool tool,
                                                               List<Map<String, Object>> calls) throws Exception {
        ExecutorService pool = Executors.newFixedThreadPool(calls.size());
        try {
            CountDownLatch start = new CountDownLatch(1);
            List<Future<McpSchema.CallToolResult>> futures = new ArrayList<>();
            for (Map<String, Object> arguments : calls) {
                futures.add(pool.submit(() -> {
                    start.await();
                    return tool.call(null, arguments);
                }));
            }
            start.countDown();
            List<McpSchema.CallToolResult> results = new ArrayList<>();
            for (Future<McpSchema.CallToolResult> future : futures) {
                results.add(future.get());
            }
            return results;
        } finally {
            pool.shutdownNow();
        }
    }

    private static JsonNode document(McpSchema.CallToolResult result) throws Exception {
        return MAPPER.readTree(((McpSchema.TextContent) result.content().get(0)).text());
    }

    @Test
    void parallelCallsWithDifferentIdsAllEndUpInTheFile() throws Exception {
        for (int round = 0; round < 3; round++) {
            Path roundDir = Files.createDirectory(dir.resolve("round" + round));
            URI none = URI.create("http://127.0.0.1:9/");
            Path root = roundDir.toRealPath();
            ProposeNotAffectedTool tool = new ProposeNotAffectedTool(new McpContext(root, dir,
                    Duration.ofSeconds(1), FeedUrls.of(none, none, none, none),
                    Clock.fixed(TODAY.atTime(12, 0).toInstant(ZoneOffset.UTC), ZoneOffset.UTC), new ReportCache()));
            List<Map<String, Object>> calls = new ArrayList<>();
            for (int i = 0; i < CALLS; i++) {
                calls.add(arguments("CVE-2026-" + (1000 + i)));
            }

            for (McpSchema.CallToolResult result : callTogether(tool, calls)) {
                assertThat(result.isError()).isNotEqualTo(true);
                assertThat(document(result).path("written").asBoolean()).isTrue();
            }

            List<NotAffectedEntry> entries = new ConfigLoader().loadFromRepository(root).notAffected();
            assertThat(entries).extracting(NotAffectedEntry::id)
                    .containsExactlyInAnyOrderElementsOf(calls.stream().map(c -> (String) c.get("id")).toList());
        }
    }

    @Test
    void twoParallelCallsForTheSameEntryWriteOneAndRefuseOne() throws Exception {
        for (int round = 0; round < 5; round++) {
            Path root = Files.createDirectory(dir.resolve("same" + round)).toRealPath();
            URI none = URI.create("http://127.0.0.1:9/");
            ProposeNotAffectedTool tool = new ProposeNotAffectedTool(new McpContext(root, dir,
                    Duration.ofSeconds(1), FeedUrls.of(none, none, none, none),
                    Clock.fixed(TODAY.atTime(12, 0).toInstant(ZoneOffset.UTC), ZoneOffset.UTC), new ReportCache()));

            List<McpSchema.CallToolResult> results = callTogether(tool,
                    List.of(arguments("CVE-2026-1"), arguments("CVE-2026-1")));

            assertThat(results).filteredOn(r -> !Boolean.TRUE.equals(r.isError())).hasSize(1);
            McpSchema.CallToolResult refused = results.stream()
                    .filter(r -> Boolean.TRUE.equals(r.isError())).findFirst().orElseThrow();
            assertThat(document(refused).path("error").path("message").asText()).contains("already has a notAffected "
                    + "entry for CVE-2026-1").contains("nothing was written");
            assertThat(new ConfigLoader().loadFromRepository(root).notAffected()).hasSize(1);
        }
    }
}
