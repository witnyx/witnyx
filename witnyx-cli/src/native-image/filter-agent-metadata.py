"""Turns the native-image agent's output into Witnyx's committed reachability metadata (Plan 4A Task 6).

Run it from the repository root, after the tests ran under the agent and wrote AGENT_DIR:

    python3 -I witnyx-cli/src/native-image/filter-agent-metadata.py witnyx-cli/target/native-agent

It reads AGENT_DIR/reachability-metadata.json and writes
witnyx-cli/src/main/resources/META-INF/native-image/com.witnyx/witnyx-cli/reachability-metadata.json.

Kept (Plan 4A ruling 15, Plan 5 ruling 5):
- reflection and JNI entries for Witnyx's own main classes, Jackson (with SnakeYAML, which Jackson's YAML
  module uses), picocli, the MCP Java SDK with Reactor and SLF4J, and the JDK;
- full reflection for every type in MCP_SCHEMA_TYPES, whether the agent saw it or not;
- JDK module resources and resource bundles.

Dropped: test classes and test libraries (JUnit, AssertJ, Byte Buddy, Surefire, the JSON Schema validator, the
JDK's HTTP server behind StubHttpServer), hidden classes, and every class-path resource the agent saw. The
class-path resources are replaced by RESOURCE_GLOBS, one per kind of bundled file, so a new file of a known kind
is included without running the agent again. The script fails when a bundled file matches none of them, and when
a class that Jackson reads or writes is missing. Also dropped: what only the machine running the agent needed
(MACHINE_SPECIFIC_*).
"""

import json
import re
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
MAIN_CLASS_DIRS = [ROOT / "witnyx-core" / "target" / "classes", ROOT / "witnyx-cli" / "target" / "classes"]
RESOURCE_ROOTS = [ROOT / "witnyx-core" / "src" / "main" / "resources",
                  ROOT / "witnyx-cli" / "src" / "main" / "resources"]
OUTPUT = (ROOT / "witnyx-cli" / "src" / "main" / "resources" / "META-INF" / "native-image"
          / "com.witnyx" / "witnyx-cli" / "reachability-metadata.json")

# Every bundled file: schemas, the BSI profile, the SPDX lists, eol-map.json, agents.json, generator-hints.json,
# version.properties and the init templates. By extension, because some of these folders also hold classes.
RESOURCE_GLOBS = [
    "com/witnyx/**/*.json",
    "com/witnyx/**/*.txt",
    "com/witnyx/**/*.properties",
    "com/witnyx/**/*.md",
    "com/witnyx/**/*.yml",
]

# Entries the agent did not record but the native binary needs, added by hand (Plan 4A Task 6, the spike's round of
# fixes), for example {"type": "com.witnyx.Example", "allDeclaredConstructors": True, "allDeclaredMethods": True,
# "allDeclaredFields": True}. Kept here so that a new run of the agent does not lose them.
EXTRA_REFLECTION = [
    # Jackson creates the array class of each record list it writes for vex (Plan X3); the native binary failed with
    # "Cannot reflectively instantiate the array class 'com.witnyx.cli.VexSummary$Statement[]'" without them.
    {"type": "com.witnyx.cli.VexSummary$Skipped[]"},
    {"type": "com.witnyx.cli.VexSummary$Statement[]"},
    {"type": "com.witnyx.core.vex.OpenVexDocument$Product[]"},
    {"type": "com.witnyx.core.vex.OpenVexDocument$Statement[]"},
    {"type": "com.witnyx.core.vex.OpenVexDocument$Subcomponent[]"},
]

# The classes Jackson builds or writes by reflection. Each must survive the filter.
DATABIND_TYPES = [
    "com.witnyx.core.report.Report",
    "com.witnyx.core.error.ErrorReport",
    "com.witnyx.core.checks.quality.BsiProfile",
    "com.witnyx.core.checks.quality.GeneratorHints",
    "com.witnyx.core.policy.ConfigLoader$RawConfig",
    "com.witnyx.cli.mcp.ProposeNotAffectedTool$Proposal",
    "com.witnyx.cli.mcp.ProposeNotAffectedTool$Entry",
    "com.witnyx.cli.VexSummary",
    "com.witnyx.core.vex.OpenVexDocument",
]

# The MCP SDK's message records that Jackson reads or writes in every MCP session (Plan 5 ruling 5). Each must
# survive the filter; the MCP tests reach them.
MCP_DATABIND_TYPES = [
    "io.modelcontextprotocol.spec.McpSchema$JSONRPCRequest",
    "io.modelcontextprotocol.spec.McpSchema$JSONRPCNotification",
    "io.modelcontextprotocol.spec.McpSchema$JSONRPCResponse",
    "io.modelcontextprotocol.spec.McpSchema$InitializeRequest",
    "io.modelcontextprotocol.spec.McpSchema$InitializeResult",
    "io.modelcontextprotocol.spec.McpSchema$ListToolsResult",
    "io.modelcontextprotocol.spec.McpSchema$CallToolRequest",
    "io.modelcontextprotocol.spec.McpSchema$CallToolResult",
    "io.modelcontextprotocol.spec.McpSchema$TextContent",
    "io.modelcontextprotocol.spec.McpSchema$Tool",
]

# Every type below this prefix is a message record that a client may send (see main()).
MCP_SCHEMA_PREFIX = "io.modelcontextprotocol.spec.McpSchema$"

# Every type nested in McpSchema (SDK 2.1.0), at any depth: records, enums, interfaces and builders. Each gets full
# reflection whether or not the agent saw it, because a client may send any of them; for example the answer to
# roots/list, which no test sent before the Plan 5 fix wave. Generated once from McpSchema.class.getDeclaredClasses(),
# recursively. McpSchemaMetadataTest fails, and names the missing types, when the SDK gains one.
MCP_SCHEMA_TYPES = [MCP_SCHEMA_PREFIX + name for name in (
    "Annotated", "Annotations", "Annotations$Builder", "AudioContent", "AudioContent$Builder", "BlobResourceContents",
    "BlobResourceContents$Builder", "BooleanSchema", "BooleanSchema$Builder", "CallToolRequest",
    "CallToolRequest$Builder", "CallToolResult", "CallToolResult$Builder", "ClientCapabilities",
    "ClientCapabilities$Builder", "ClientCapabilities$Elicitation", "ClientCapabilities$Elicitation$Builder",
    "ClientCapabilities$Elicitation$Form", "ClientCapabilities$Elicitation$Url",
    "ClientCapabilities$RootCapabilities", "ClientCapabilities$RootCapabilities$Builder",
    "ClientCapabilities$Sampling", "CompleteReference", "CompleteRequest", "CompleteRequest$Builder",
    "CompleteRequest$CompleteArgument", "CompleteRequest$CompleteContext", "CompleteRequest$CompleteContext$Builder",
    "CompleteResult", "CompleteResult$CompleteCompletion", "Content", "CreateMessageRequest",
    "CreateMessageRequest$Builder", "CreateMessageRequest$ContextInclusionStrategy", "CreateMessageResult",
    "CreateMessageResult$Builder", "CreateMessageResult$StopReason", "ElicitFormRequest", "ElicitFormRequest$Builder",
    "ElicitRequest", "ElicitResult", "ElicitResult$Action", "ElicitResult$Builder", "ElicitUrlRequest",
    "ElicitUrlRequest$Builder", "ElicitationCompleteNotification", "EmbeddedResource", "EmbeddedResource$Builder",
    "EnumSchemaOption", "ErrorCodes", "GetPromptRequest", "GetPromptRequest$Builder", "GetPromptResult",
    "GetPromptResult$Builder", "Icon", "Icon$Builder", "Identifier", "ImageContent", "ImageContent$Builder",
    "Implementation", "Implementation$Builder", "InitializeRequest", "InitializeRequest$Builder", "InitializeResult",
    "InitializeResult$Builder", "JSONRPCMessage", "JSONRPCNotification", "JSONRPCRequest", "JSONRPCResponse",
    "JSONRPCResponse$JSONRPCError", "JsonSchema", "JsonSchema$Builder", "LegacyTitledEnumSchema",
    "LegacyTitledEnumSchema$Builder", "ListPromptsResult", "ListPromptsResult$Builder", "ListResourceTemplatesResult",
    "ListResourceTemplatesResult$Builder", "ListResourcesResult", "ListResourcesResult$Builder", "ListRootsResult",
    "ListRootsResult$Builder", "ListToolsResult", "ListToolsResult$Builder", "LoggingLevel",
    "LoggingMessageNotification", "LoggingMessageNotification$Builder", "Meta", "ModelHint", "ModelPreferences",
    "ModelPreferences$Builder", "Notification", "NumberSchema", "NumberSchema$Builder", "PaginatedRequest",
    "PaginatedResult", "ProgressNotification", "ProgressNotification$Builder", "Prompt", "Prompt$Builder",
    "PromptArgument", "PromptArgument$Builder", "PromptMessage", "PromptMessage$Builder", "PromptReference",
    "PromptReference$Builder", "ReadResourceRequest", "ReadResourceRequest$Builder", "ReadResourceResult",
    "ReadResourceResult$Builder", "Request", "Resource", "Resource$Builder", "ResourceContent", "ResourceContents",
    "ResourceLink", "ResourceLink$Builder", "ResourceReference", "ResourceTemplate", "ResourceTemplate$Builder",
    "ResourcesUpdatedNotification", "Result", "Role", "Root", "Root$Builder", "SamplingMessage",
    "SamplingMessage$Builder", "ServerCapabilities", "ServerCapabilities$Builder",
    "ServerCapabilities$CompletionCapabilities", "ServerCapabilities$LoggingCapabilities",
    "ServerCapabilities$PromptCapabilities", "ServerCapabilities$PromptCapabilities$Builder",
    "ServerCapabilities$ResourceCapabilities", "ServerCapabilities$ResourceCapabilities$Builder",
    "ServerCapabilities$ToolCapabilities", "ServerCapabilities$ToolCapabilities$Builder", "SetLevelRequest",
    "StringSchema", "StringSchema$Builder", "SubscribeRequest", "SubscribeRequest$Builder", "TextContent",
    "TextContent$Builder", "TextResourceContents", "TextResourceContents$Builder", "TitledMultiSelectEnumSchema",
    "TitledMultiSelectEnumSchema$Builder", "TitledMultiSelectItems", "TitledMultiSelectItems$Builder",
    "TitledSingleSelectEnumSchema", "TitledSingleSelectEnumSchema$Builder", "Tool", "Tool$Builder", "ToolAnnotations",
    "ToolAnnotations$Builder", "UnsubscribeRequest", "UnsubscribeRequest$Builder", "UntitledMultiSelectEnumSchema",
    "UntitledMultiSelectEnumSchema$Builder", "UntitledMultiSelectItems", "UntitledMultiSelectItems$Builder",
    "UntitledSingleSelectEnumSchema", "UntitledSingleSelectEnumSchema$Builder",
)]

KEPT_PREFIXES = ("com.fasterxml.jackson.", "org.yaml.snakeyaml.", "picocli.",
                 "io.modelcontextprotocol.", "reactor.", "org.slf4j.",
                 "java.", "javax.", "jdk.", "sun.", "com.sun.")
TEST_ONLY_PREFIXES = ("com.sun.net.httpserver.", "sun.net.httpserver.")
TEST_ONLY_MODULES = ("jdk.httpserver",)
# What only the machine that ran the agent needed (plan M3, plan-1-followups P1-246): Flight Recorder and JVM
# management, which the agent's own JVM loads, and the logging bundle of that machine's country (logging_en_JO).
# ReachabilityMetadataTest holds the committed file to the same three rules.
MACHINE_SPECIFIC_PREFIXES = ("jdk.jfr.", "jdk.internal.event.", "sun.management.", "com.sun.management.")
MACHINE_SPECIFIC_MODULES = ("jdk.jfr",)
MACHINE_SPECIFIC_RESOURCE = re.compile(r"sun/util/logging/resources/logging_[a-z]+_[A-Z]+\.properties")
PRIMITIVES = {"boolean", "byte", "char", "short", "int", "long", "float", "double", "void"}


def main_classes():
    names = set()
    for root in MAIN_CLASS_DIRS:
        if not root.is_dir():
            sys.exit(f"{root} is missing; build the project first.")
        for file in root.rglob("*.class"):
            names.add(file.relative_to(root).with_suffix("").as_posix().replace("/", "."))
    return names


def element_type(name):
    while name.endswith("[]"):
        name = name[:-2]
    if name.startswith("["):
        name = name.lstrip("[")
        name = name[1:-1] if name.startswith("L") and name.endswith(";") else "int"
    return name


def kept_type(name, mains):
    base = element_type(name)
    if base.startswith(MACHINE_SPECIFIC_PREFIXES):
        return False
    if base in PRIMITIVES:
        return True
    if "$$Lambda" in base or "/0x" in base:
        return False
    if base.startswith("com.witnyx."):
        return base in mains
    if base.startswith(TEST_ONLY_PREFIXES):
        return False
    return base.startswith(KEPT_PREFIXES)


def type_names(value):
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [name for item in value.values() for name in type_names(item)]
    if isinstance(value, list):
        return [name for item in value for name in type_names(item)]
    return []


def resource_path(entry):
    return (entry.get("glob") or entry.get("pattern") or "").replace("\\Q", "").replace("\\E", "")


def kept_resource(entry):
    if entry.get("module") in MACHINE_SPECIFIC_MODULES or MACHINE_SPECIFIC_RESOURCE.fullmatch(resource_path(entry)):
        return False
    if "module" in entry:
        return entry["module"] not in TEST_ONLY_MODULES
    path = resource_path(entry).replace("/", ".")
    return path.startswith(KEPT_PREFIXES) and not path.startswith(TEST_ONLY_PREFIXES)


def unique_sorted(entries):
    """Without duplicates, sorted by the type, file or bundle they name, so a new run gives a readable diff."""
    by_text = {json.dumps(entry, sort_keys=True): entry for entry in entries}

    def key(text):
        entry = by_text[text]
        return json.dumps(entry.get("type") or entry.get("glob") or entry.get("name") or ""), text

    return [by_text[text] for text in sorted(by_text, key=key)]


def filter_types(entries, mains, dropped):
    kept = []
    for entry in entries:
        names = type_names(entry.get("type", entry.get("name")))
        if not names or not all(kept_type(name, mains) for name in names):
            dropped.update(".".join(element_type(name).split(".")[:2]) for name in names[:1])
            continue
        entry = dict(entry)
        condition = entry.get("condition", {}).get("typeReached")
        if condition is not None and not kept_type(condition, mains):
            del entry["condition"]
        kept.append(entry)
    return unique_sorted(kept)


def glob_matches(glob, path):
    regex = ""
    i = 0
    while i < len(glob):
        if glob.startswith("**/", i):
            regex += "(?:[^/]+/)+"
            i += 3
        elif glob[i] == "*":
            regex += "[^/]*"
            i += 1
        else:
            regex += re.escape(glob[i])
            i += 1
    return re.fullmatch(regex, path) is not None


def uncovered_resources():
    missing = []
    for root in RESOURCE_ROOTS:
        for file in sorted(root.rglob("*")):
            relative = file.relative_to(root).as_posix()
            if file.is_file() and not relative.startswith("META-INF/") \
                    and not any(glob_matches(glob, relative) for glob in RESOURCE_GLOBS):
                missing.append(relative)
    return missing


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: filter-agent-metadata.py AGENT_DIR")
    source = Path(sys.argv[1]) / "reachability-metadata.json"
    if not source.is_file():
        sys.exit(f"{source} is missing. The agent writes this file; if it wrote reflect-config.json and the other "
                 "older files instead, stop and report it (Plan 4A Task 6, spike step).")
    raw = json.loads(source.read_text(encoding="utf-8"))
    raw.setdefault("reflection", [])
    raw.setdefault("resources", [])
    mains = main_classes()
    dropped = Counter()
    result = {}
    for key, value in raw.items():
        if key == "reflection":
            result[key] = filter_types(value + EXTRA_REFLECTION, mains, dropped)
        elif key == "jni":
            result[key] = filter_types(value, mains, dropped)
        elif key == "resources":
            agent_resources = [entry for entry in value if kept_resource(entry)]
            result[key] = unique_sorted(agent_resources) + [{"glob": glob} for glob in RESOURCE_GLOBS]
        elif key == "bundles":
            result[key] = unique_sorted(entry for entry in value
                                        if "module" in entry or kept_type(entry.get("name", ""), mains))
        else:
            print(f"note: kept the section '{key}' unchanged; review it by hand")
            result[key] = value

    # A client can send any capability or request the SDK reads into a McpSchema record, and Jackson builds them by
    # reflection. The agent records only what the tests sent, and a nested record that Jackson merely introspected
    # has no constructor entry (the native binary then fails initialize with MissingReflectionRegistrationError).
    # So every McpSchema type in MCP_SCHEMA_TYPES gets an entry, and every McpSchema entry gets full reflection.
    agent_reflected = {name for entry in result.get("reflection", []) for name in type_names(entry.get("type"))}
    unlisted = sorted(name for name in agent_reflected
                      if name.startswith(MCP_SCHEMA_PREFIX) and name not in MCP_SCHEMA_TYPES)
    if "reflection" in result:
        result["reflection"] = unique_sorted(result["reflection"] + [{"type": name} for name in MCP_SCHEMA_TYPES
                                                                     if name not in agent_reflected])
    for entry in result.get("reflection", []):
        names = type_names(entry.get("type"))
        if names and all(name.startswith(MCP_SCHEMA_PREFIX) for name in names):
            entry["allDeclaredConstructors"] = True
            entry["allDeclaredMethods"] = True
            entry["allDeclaredFields"] = True

    problems = []
    for path in uncovered_resources():
        problems.append(f"bundled file matches no resource glob: {path}")
    reflected = {name for entry in result.get("reflection", []) for name in type_names(entry.get("type"))}
    for name in DATABIND_TYPES:
        if name not in mains:
            problems.append(f"{name} is not a main class any more; update DATABIND_TYPES")
        elif name not in reflected:
            problems.append(f"no reflection entry for {name}; run the core tests under the agent too")
    for name in MCP_DATABIND_TYPES:
        if name not in agent_reflected:
            problems.append(f"no reflection entry for {name}; the MCP tests did not run under the agent")
    for name in unlisted:
        problems.append(f"the agent saw {name}, which MCP_SCHEMA_TYPES lacks; add every type McpSchemaMetadataTest "
                        "names")
    for entry in result.get("reflection", []):
        for name in type_names(entry.get("type")):
            if name.startswith(MCP_SCHEMA_PREFIX) and not entry.get("allDeclaredConstructors"):
                problems.append(f"{name} has no full reflection entry; a client could not construct it")

    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(json.dumps(result, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")
    print(f"wrote {OUTPUT.relative_to(ROOT)}")
    for key in ("reflection", "jni", "resources", "bundles"):
        print(f"  {key}: {len(result.get(key, []))} entries")
    kept = Counter(".".join(element_type(name).split(".")[:2])
                   for key in ("reflection", "jni") for entry in result.get(key, [])
                   for name in type_names(entry.get("type"))[:1])
    print("kept, by package:")
    for prefix, count in sorted(kept.items()):
        print(f"  {prefix}: {count}")
    print("dropped, by package:")
    for prefix, count in sorted(dropped.items()):
        print(f"  {prefix}: {count}")
    for problem in problems:
        print(f"PROBLEM: {problem}")
    sys.exit(1 if problems else 0)


if __name__ == "__main__":
    main()
