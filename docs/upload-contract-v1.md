# The upload contract, version 1

`witnyx upload` sends an SBOM, and optionally the report that `witnyx check` wrote for it, to a Witnyx server, which records the deploy. This page is the contract between the two, published here so that anyone can see exactly what leaves the machine. The service implements the contract, and the service's behaviour is binding: if this page and the service ever disagree, the service wins and this page is corrected.

Only `upload` sends anything to a server, only to the address you give, and only with a key. `check`, `init`, `cache update`, `version`, `schema` and `mcp` never contact it, and there is no telemetry.

```bash
export WITNYX_API_URL="https://witnyx.example.com"
witnyx upload --sbom "bom.json" --report "witnyx-report.json" --env "$DEPLOY_ENV"
witnyx upload --sbom "bom.json" --env "production" --event "release" --commit "$RELEASE_SHA"
witnyx upload --sbom "bom.json" --env "$DEPLOY_ENV" --require-upload
```

Quote every value, as these examples do. An unset variable then becomes an empty value, which `upload` refuses with a warning and exit code 0. Unquoted, it becomes a missing value, which stops the command before it starts, with exit code 2.

## The contract

### Request

`POST /api/v1/deploys`, `Authorization: Bearer <key>`, `Content-Type: multipart/form-data`.

| Part | Required | Content | Cap |
|---|---|---|---|
| `metadata` | yes | JSON, UTF-8 (below) | 64 KiB |
| `sbom` | yes | The SBOM file's bytes: CycloneDX JSON or XML, or SPDX 2.2 / 2.3 JSON | 50 MiB |
| `report` | no | The report v1 JSON that `witnyx check` wrote for this SBOM | 8 MiB |

`sbom` and `report` are file parts: their `Content-Disposition` carries a `filename` (any value; the server ignores it), as `curl -F sbom=@bom.json` sends it. Without one, the servlet container treats the part as a form field, and form fields together may not exceed 72 KiB, so a larger SBOM would get `413 too_large`. Part content types are ignored. Any other part name, or a part sent twice, is refused.

### Metadata

One JSON object. Duplicate members, unknown members and wrong types are refused.

| Member | Required | Rule |
|---|---|---|
| `uploadVersion` | yes | the integer `1` |
| `environment` | yes | `^[a-z0-9][a-z0-9-]{0,31}$` |
| `event` | yes | `deploy` or `release` |
| `commit` | no | `^[0-9a-f]{7,64}$` |
| `reportedAt` | no | the CI's clock, a UTC instant `^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?Z$` |
| `client` | no | `{"name": ^[a-z0-9][a-z0-9-]{0,31}$, "version": ^[0-9A-Za-z.+-]{1,32}$}`, both required inside |
| `gaps` | no | at most 100 objects, each `{"failedAt" (UTC instant as above, required), "environment" (required), "event" (required), "commit" (optional), "reason" (required: network, timeout, http_status, rate_limited, rejected or other)}` |

`null` is refused for every member; leave an optional member out instead.

### Success

`201 Created`, `application/json`:

```json
{
  "uploadVersion": 1,
  "deploy": "<uuid>",
  "service": "<uuid>",
  "receivedAt": "2026-11-16T10:00:01.234Z",
  "evidence": {"seq": 42, "hash": "<64 lowercase hex>"},
  "sbom": {"sha256": "<64 lowercase hex>", "format": "cyclonedx", "components": 120, "componentsWithPurl": 118},
  "report": {"sha256": "<64 lowercase hex>"},
  "gapsRecorded": 0
}
```

`report` is `null` when no report was sent. `format` is `cyclonedx` or `spdx`.

### Errors

`application/json`, `{"error": {"code": "<code>", "message": "<fixed text>", "field": "<member>" or null}}`. `field` is set only for `metadata_invalid`, and only to a member name from the table above (`gaps[3].reason` style for gaps).

| Status | Code | When |
|---|---|---|
| 401 | `unauthorized` | No `Authorization` header, not `Bearer`, a malformed, unknown or revoked key; the answer carries `WWW-Authenticate: Bearer` |
| 415 | `not_multipart` | Not `multipart/form-data`, or a body that cannot be read as multipart |
| 400 | `unknown_part`, `metadata_missing`, `sbom_missing` | Part names |
| 400 | `metadata_invalid` | Metadata breaks a rule above |
| 400 | `sbom_not_parsed`, `sbom_unsupported`, `sbom_empty` | Witnyx's SBOM parser could not read the SBOM (`WX-SBOM-PARSE`, `WX-SBOM-UNSUPPORTED`, `WX-SBOM-EMPTY`) |
| 400 | `report_not_json`, `report_not_v1`, `report_sbom_mismatch` | The report check (below) |
| 413 | `too_large` | One of these messages, always with `field` null: "the `<part>` part is larger than its cap of `<n>` bytes" (a part over its cap, named); "the upload is over the server's limits on its size or on its number of parts" (the servlet container's own limits, which name no part); "the metadata holds more values than the service accepts", "the SBOM holds more values than the service accepts" or "the report holds more values than the service accepts" (a value cap) |
| 429 | `rate_limited` | One of these messages, each with `Retry-After` in whole seconds: "this API key has reached its uploads for the last hour" (the key's 60 uploads in a rolling hour; `Retry-After` until the oldest leaves the hour); "too many uploads from this address had an unknown or revoked API key in the last hour" (20 refused keys from one address in an hour, unless a key from it was accepted in that hour; `Retry-After` until the address's hour ends); "the server is busy with other uploads; try again in a few seconds" (too many uploads at once, in all or for the workspace, or while the SBOM waits up to 30 seconds to be read; `Retry-After` 5 to 15 seconds) |
| 500 | `internal` | Anything else; nothing is recorded |

Nothing is recorded unless the answer is 201. The checks run in this order, so a request without a valid key is answered before its body is read:

1. the address's refused keys (429);
2. the key (401);
3. how many uploads the service is receiving (429, busy);
4. the key's hourly limit (429);
5. the content type (415);
6. reading the parts (413 over the container's limits), then the part names (400);
7. each part against its cap, in the order `metadata`, `sbom`, `report` (413);
8. a turn to read the SBOM, waited for up to 30 seconds (429, busy);
9. the metadata, the SBOM and the report (400, or 413 for a value cap), then 201.

Every upload the key's hourly limit lets through counts against the hour, even if it is then refused.

Two notes on the service as built:

- The container's limits are 51 MiB for one part, 60 MiB for the whole body and 72 KiB for the form fields (parts without a file name) together.
- After an early 401, 429 or 415, the container reads at most 2 MiB of the unread body and closes the connection. A client sending a larger SBOM may then see the connection close instead of the JSON answer. The container sends `100 Continue` only when the service starts to read the body (`continueResponseTiming=onRead`), so a client that sends `Expect: 100-continue` and waits, as `witnyx upload` does, gets that answer before it sends any of the body.

### What the service does with an upload

- **What an upload records.** One `deploy` entry on the customer's evidence chain. In the same transaction, it is preceded by one `upload_gap_reported` entry per gap.
- **The report check.** The service checks the report structurally:
  - strict JSON with no duplicate members;
  - `schema` equal to `https://witnyx.dev/schemas/report/v1.json`;
  - `tool.name` equal to `witnyx`;
  - `sbom.sha256` equal to the uploaded SBOM's SHA-256.
- **Keys.** A key is `wxk_` plus 43 base64url characters. The service stores its first 12 characters as its prefix. Each key may upload 60 times per rolling hour.
- **The CI's times.** `reportedAt` and `failedAt` come from the CI machine's clock. The service records them as reported by the customer; its own `receivedAt` is authoritative.

The service records what was uploaded and when. That record does not make a product compliant with the EU Cyber Resilience Act or any other law.

## What `witnyx upload` sends

One `POST` per attempt, at most three attempts (see "Retries"), to `/api/v1/deploys` at the server's address (`--api-url`, else `WITNYX_API_URL`). The request is HTTP/1.1, and its headers are `Authorization: Bearer <key>`, `Content-Type: multipart/form-data; boundary=witnyx-<32 hex>`, `Accept: application/json` and `User-Agent: witnyx/<version> (+https://witnyx.dev)`, plus the `Host` and `Content-Length` that the JDK adds, and `Expect: 100-Continue`, as the JDK writes it. The body follows the service's `100 Continue`. An answer that comes instead, such as a 401 or a 429, is the attempt's answer, and no byte of the body is sent. Without any answer within 5 seconds, the JDK sends the body anyway, so a server or proxy that ignores the expectation costs each attempt those 5 seconds. Redirects are never followed, because a redirect would carry the key.

The body holds these parts, in this order:

| Part | `Content-Disposition` | `Content-Type` | Content |
|---|---|---|---|
| `metadata` | `form-data; name="metadata"` | `application/json` | The metadata below |
| `sbom` | `form-data; name="sbom"; filename="sbom"` | `application/octet-stream` | The `--sbom` file's bytes, unchanged |
| `report` | `form-data; name="report"; filename="report.json"` | `application/json` | The `--report` file's bytes, unchanged; only when `--report` was given and the report passed the check in "When it sends nothing" |

The file names are fixed: the paths of the files on this machine are never sent. The report itself is sent as `check` wrote it, and it holds the path of the SBOM that `check` read, in `sbom.path` (left out when `check` read the SBOM from standard input). Leave out `--report` if that path must stay on the machine.

The metadata has these members, in this order. An optional member without a value is left out, never `null`:

- `uploadVersion`: `1`.
- `environment`: `--env`.
- `event`: `--event`, `deploy` by default.
- `commit`, when there is one. It is `--commit`, or without `--commit` the first of these variables that holds a commit: `GITHUB_SHA`, `CI_COMMIT_SHA`, `BITBUCKET_COMMIT`, `CIRCLE_SHA1`, `BUILDKITE_COMMIT`, `BUILD_SOURCEVERSION`, `GIT_COMMIT`, `TRAVIS_COMMIT`, `DRONE_COMMIT_SHA`, `CODEBUILD_RESOLVED_SOURCE_VERSION`, `SEMAPHORE_GIT_SHA`. The value is trimmed and lower-cased. A `--commit` that is then not 7 to 64 hexadecimal characters is left out, with a note, and no variable is tried. A variable whose value is not a commit is skipped, with a note that names the variable but not its value. Where the commit came from is shown in the success line and in the upload document's `commitSource`.
- `reportedAt`: this machine's clock, in UTC with three fraction digits, such as `2026-11-18T10:00:00.000Z`.
- `client`: `{"name": "witnyx", "version": "<the CLI's version>"}`, left out if the version does not match the contract's pattern.
- `gaps`: the remembered failures, oldest first, at most 100 (see "Remembered failures"). Left out when there are none.

For example:

```json
{"uploadVersion":1,"environment":"production","event":"deploy","commit":"4f2a9c1e8b7d6a5f4e3d2c1b0a9f8e7d6c5b4a39","reportedAt":"2026-11-18T10:00:00.000Z","client":{"name":"witnyx","version":"0.1.0"},"gaps":[{"failedAt":"2026-11-17T09:12:03.000Z","environment":"production","event":"deploy","reason":"network"}]}
```

Nothing else is sent: no other part, header or request, no name of this machine or of its user, no path and no other variable.

## When it sends nothing

These checks run first, in this order. The first one that fails stops the run, and nothing is sent:

1. `--timeout` must be at least 1 second. Failure `bad_input`.
2. The server's address: with neither `--api-url` nor `WITNYX_API_URL`, the failure is `no_server`; an address that is refused (neither `http` nor `https`, or `http` to a host that is not on this machine; no host; user information, a path, a query or a fragment) is `bad_input`. The option wins, and the variable is not read when the option is given. A refusal is a fixed text that names only the source, never the address.
3. The key: `WITNYX_API_KEY` missing or empty is `no_key`; a value that is not 1 to 256 printable ASCII characters with no space is `bad_input`. With no key, nothing is read either: not the SBOM, not the remembered failures.
4. `--env` must be given and match the contract's pattern: lower-case letters, digits and hyphens, starting with a letter or a digit, at most 32 characters. Failure `bad_input`.
5. `--event` must be `deploy` or `release`. Failure `bad_input`.
6. The commit never stops the run (see above).
7. The SBOM, failure `sbom`. `--sbom` must be given, with a path: there is no `-` for standard input and no search for an SBOM. It must be a regular file (a symbolic link is followed; a folder, a pipe or a device is refused) of at most 50 MiB, and Witnyx's own SBOM parser, the one the service uses, must read it. A missing file is `WX-SBOM-NOT-FOUND`; a file that is not regular or is too large is `WX-CONFIG`; an SBOM the parser refuses has the parser's code, `WX-SBOM-PARSE`, `WX-SBOM-UNSUPPORTED` or `WX-SBOM-EMPTY`.

The report is checked last, and a report problem never stops the upload. A report that the service would refuse would make it refuse the whole upload, so the SBOM is sent without it, a note says why, and the upload document's `reportLeftOut` holds the reason. The checks match the service's own:

- a regular file of at most 8 MiB;
- not UTF-16 or UTF-32: its first byte is not `0xFE` or `0xFF`, and none of its first four bytes is zero;
- strict JSON, with no duplicate members and nothing after the root value, and the root is an object;
- `schema` is the string `https://witnyx.dev/schemas/report/v1.json`;
- `tool.name` is the string `witnyx`;
- `sbom.sha256` is a string equal to the SBOM's SHA-256.

So a deploy job that builds its SBOM again after `check` still gets its deploy recorded, without the report.

## Failures and the deploy

When the service records the upload, standard output gets one line, `Uploaded <sbom path> (<n> components) to <host>: deploy <uuid>, evidence entry <seq>, commit <commit> (from <source>).` (without the commit when there is none), and one more, `Reported <n> earlier uploads that failed.`, when the upload carried remembered failures. A 201 whose answer cannot be read still counts as recorded, and the line is then `Uploaded <sbom path> (<n> components) to <host>; the service's answer could not be read.`

An upload that is not recorded never blocks a deploy by default. Standard error gets these lines, the `hint:` line only when there is a hint, and the exit code is 0:

```text
warning <code>: The upload was not recorded: <message>
hint: <what to do>
note: The deploy is not blocked. <memory sentence> Pass --require-upload to fail the build instead.
```

With `--require-upload`, the first line starts with `error` instead of `warning`, the `note:` line holds only the memory sentence, and the exit code is 2. Any other note comes before these lines, as `note: <text>`. In agent mode, standard output carries the upload document instead (`witnyx schema upload` prints its schema), and every line on standard error starts with `witnyx: `; [AGENTS.md](../AGENTS.md) describes it. The memory sentence is one of these:

- "The failure is remembered in `<folder>` and reported with the next upload from this machine that succeeds, if the folder is kept." When the folder did not exist before the run, it goes on: "The folder did not exist before this run, so this runner may start empty each time: keep the folder between runs, for example with your CI's cache, or this failure is lost."
- "The failure could not be remembered: `<why>`."
- "This failure is not remembered: it was found before the key, --env and --event it would be filed under were all accepted." This one is for `no_server`, `no_key` and `bad_input`.

On GitHub Actions (`GITHUB_ACTIONS` is `true`), a run that is not recorded also prints one workflow command on standard output, which GitHub shows as an annotation. It is fixed text with the failure's reason, and it is printed only for a person and only without `--require-upload`, because with it the failed step speaks for itself:

```text
::warning title=Witnyx upload::The upload was not recorded (<reason>). The deploy went ahead; see this step's log.
```

The exit codes of `upload` are exactly these. It never exits 1.

| Code | Meaning |
|---|---|
| 0 | The service recorded the upload; or it did not, and `--require-upload` was not given. |
| 2 | The service did not record the upload and `--require-upload` was given; or the arguments could not be parsed: an unknown option, an option without its value, or a `--timeout` that is not a whole number. |

Once the service has answered 201, nothing turns the run into a failure: a person or an agent would otherwise upload the same deploy again.

Every failure has a reason. The reason decides how a failure is remembered:

| Reason | Code | When | Remembered as |
|---|---|---|---|
| `no_server` | `WX-CONFIG` | Neither `--api-url` nor `WITNYX_API_URL` is set | not remembered |
| `no_key` | `WX-CONFIG` | `WITNYX_API_KEY` is not set | not remembered |
| `bad_input` | `WX-CONFIG` | The server's address, the key, `--env`, `--event` or `--timeout` was refused | not remembered |
| `sbom` | `WX-CONFIG` or `WX-SBOM-*` | The SBOM is missing, not a regular file, too large or could not be read | `other` |
| `network` | `WX-UPLOAD` | No connection could be made, or the connection failed | `network` |
| `tls` | `WX-UPLOAD` | The secure connection could not be made, before any of the upload was handed over | `other` |
| `timeout` | `WX-UPLOAD` | The `--timeout` budget ran out | `timeout` |
| `rate_limited` | `WX-UPLOAD` | The service answered 429 | `rate_limited` |
| `rejected` | `WX-UPLOAD` | The service answered any other 4xx | `rejected` |
| `http_status` | `WX-UPLOAD` | Any other answer but 201, such as a 5xx, a 3xx or a 2xx other than 201 | `http_status` |
| `internal` | `WX-INTERNAL` | A fault in witnyx | `other` |

### Retries

The `--timeout` budget (default 120 seconds) starts before the checks above and covers the lock on the remembered failures, every attempt, every wait and the answer. At most three attempts are made, and an attempt is repeated only when the service cannot have recorded the upload:

- No connection could be made. The waits are 1 second, then 2 seconds.
- The connection failed before the whole upload was handed over. The same waits. When at least 2 MiB of the upload had been handed over before the connection closed, the hint adds that the service closes the connection like this when it refuses the key or the hourly limit before reading a large upload. With `Expect: 100-continue` the service answers such a refusal before the body is sent, so this is left for a proxy that sends `100 Continue` itself, and for a service that did not answer within the JDK's 5 seconds.
- A 429. The wait is the `Retry-After` header, from 0 to 60 seconds, or 5 seconds without a usable one. A `Retry-After` above 60 ends the attempts.
- A 500 whose answer is the contract's error with the code `internal`: the service says it recorded nothing. Waits of 1 second, then 2 seconds.

A secure connection that could not be made, before one byte of the body had been handed over, is a `tls` failure and is not repeated: an untrusted certificate, or a server that does not speak TLS, fails the same way again. Its message names the class of the Java exception, for example "Could not make a secure connection to `<host>` (javax.net.ssl.SSLHandshakeException).", and its hint is "Check that `<host>` speaks https, with a valid certificate for its name from an authority that this machine trusts." Its `retryable` is `false`.

Every wait must end before the budget does; otherwise the attempts end, and the last failure is the result. Nothing else is repeated: not any other answer, such as a 5xx that may come from a proxy while the service went on and recorded the upload, and not a timeout or a broken connection after the whole upload was handed over.

## Remembered failures

A failure is remembered so that the next upload that succeeds can report it to the service, which records it as an `upload_gap_reported` entry. A remembered failure is called a gap.

**Where.** In `<cache folder>/uploads`. The cache folder is `--cache-dir`, or the platform's cache folder: `$XDG_CACHE_HOME/witnyx` when that variable is set, otherwise `~/Library/Caches/witnyx` on macOS, `%LOCALAPPDATA%\witnyx\cache` on Windows and `~/.cache/witnyx` elsewhere. `witnyx version` prints it as "Cache folder".

- Each key has its own main file, `gaps-<id>.json`, where `<id>` is the first 16 hexadecimal characters of the SHA-256 of the key. The key itself is never written.
- The main file is `{"v":1,"service":"<uuid>","gaps":[...]}`, with the gaps oldest first. `service` is written once an upload with that key has succeeded.
- A gap is `{"failedAt", "environment", "event", "commit", "reason"}`, with `commit` only when there was one. `failedAt` is this machine's clock. Nothing else is kept: no SBOM, no path and no message.
- The CLI refuses a folder that is a symbolic link, and on POSIX file systems one that belongs to another user. It creates the folder with mode 0700 and every file with mode 0600 (POSIX only), and sets an existing folder that grants anything to group or others to 0700. A folder it refuses or cannot use becomes a note, and the upload still runs, without the remembered failures.

**When.** A failure is remembered only when the server's address, the key, `--env` and `--event` were all accepted, because a gap the contract refuses would make every later upload fail. So `no_server`, `no_key` and `bad_input` are never remembered; the table above maps every other reason. A new failure goes into a file of its own, `gaps-<id>.new-<epoch millis>-<8 random hex>.json`, written to a temporary file in the folder first and then moved to that name in one step. So adding a failure never waits for another upload, and no reader sees a half-written file.

**Reporting.** Each upload with the key sends the 100 oldest pending gaps. After a 201, exactly the gaps it sent are removed, because the service records them in the same transaction as the deploy. The `.new-` files are merged into the main file, equal gaps are kept once, and at most 1,000 are kept: beyond that the oldest are dropped, with a note.

**The lock.** An upload holds a lock on `gaps-<id>.lock` from reading the gaps until it has removed the ones the service recorded. It waits for the lock for at most 10 seconds, and never past the `--timeout` budget. If the lock stays busy, the upload goes without gaps, with a note, and its own failure, if any, is still remembered.

**Other keys of the same service.** When a key is rotated or revoked, its failures are not lost. After a 201 whose answer it could read, the CLI records the service's ID in the key's main file. If another key's main file names the same service, its gaps and its `.new-` files are moved into this key's file, with a note, and go with the next upload. A key that never had an upload recorded has no service in its file, so its gaps stay with it.

**Damaged files.**

- An entry that the contract would refuse, or that has a member the CLI does not know, is dropped when the file is read, with a note.
- A file that is not JSON, not version 1's shape, or larger than 1 MiB is renamed `gaps-<id>.unreadable-<epoch millis>.json`, with a note. The run goes on without it.
- A file with a higher `v`, written by a newer witnyx, a file that is not a regular file, and one that cannot be read because of an I/O error are left in place, with a note. When that is the main file, the run reports none of the key's gaps and changes none of them.

**Refused gaps.** If the service answers `metadata_invalid` with the `field` `gaps[<i>]` (or `gaps[<i>].<member>`), entry `<i>` of the gaps sent is moved alone to `gaps-<id>.refused-<epoch millis>.json`. With the `field` `gaps`, all the gaps sent are moved there. A note names the file. The other gaps stay pending, and the upload's own failure is remembered as usual.

**Restoring a file.** To report the gaps of a refused or renamed file after all, rename it back to `gaps-<id>.new-<anything>.json`, keeping its `<id>`, for example `gaps-<id>.new-restored.json`. The next upload with that key merges it. A `.refused-` file is a version 1 file and can be renamed as it is. An `.unreadable-` file must first be put into version 1's shape, `{"v":1,"gaps":[...]}`. A gap that the service still refuses makes that upload fail as `rejected`, and is set aside again.

**Runners that start empty.** Many CI runners start every job with empty folders, and a failure is kept only if `<cache folder>/uploads` is kept between runs. When the folder did not exist before a run, the memory sentence says so. Keep the folder with your CI's cache, under a key that is new for every run, and restore the most recent copy. Never put it in a cache keyed by date: such a cache keeps the copy that the day's first run saved, so a later run gets back gaps that an upload since then already reported, and reports them again. On GitHub Actions:

```yaml
- uses: actions/cache@55cc8345863c7cc4c66a329aec7e433d2d1c52a9 # v6.1.0
  with:
    path: ${{ runner.temp }}/witnyx/uploads
    key: witnyx-uploads-${{ github.run_id }}-${{ github.run_attempt }}
    restore-keys: witnyx-uploads-
- name: Record the deploy
  env:
    WITNYX_API_KEY: ${{ secrets.WITNYX_API_KEY }}
    WITNYX_API_URL: ${{ vars.WITNYX_API_URL }}
    DEPLOY_ENV: production
  run: |
    witnyx upload --sbom "bom.json" --env "$DEPLOY_ENV" --cache-dir "$RUNNER_TEMP/witnyx"
```

## Duplicates

The service may record some things twice:

- **An upload that got no answer.** A timeout or a broken connection after the whole upload was handed over, or a 5xx from a proxy in front of the service, may follow an upload that the service recorded. Only the service's own `500 internal` says that nothing was recorded. The CLI cannot tell, so it remembers the failure: the service's record may then show the deploy and, with a later upload, a gap for the same deploy. The gaps that request carried also stay pending, and they are reported again with the next upload.
- **A copy of the folder restored twice.** Two runs that restore the same copy of the folder each report its gaps.

Within one folder, equal gaps are kept once. The service is planned to drop a gap equal to one it has already recorded for the same service (the same `failedAt`, `environment`, `event`, `commit` and `reason`); until it does, a repeated gap is recorded again.

## Proxies

`upload` uses the JDK's default proxy selector, as the data sources of `check` do. It reads the JVM's `https.proxyHost` and `https.proxyPort` system properties, and not the `HTTPS_PROXY` variable. For the JAR, pass them to `java`, or through `JAVA_TOOL_OPTIONS`, in which case the JVM also prints a line "Picked up JAVA_TOOL_OPTIONS: ..." on standard error:

```bash
java -Dhttps.proxyHost=proxy.example.com -Dhttps.proxyPort=3128 -jar witnyx-cli-0.1.0-SNAPSHOT.jar upload --sbom "bom.json" --env "$DEPLOY_ENV"
```

The native binary takes the same properties as arguments, for example `witnyx -Dhttps.proxyHost=proxy.example.com -Dhttps.proxyPort=3128 upload --sbom "bom.json" --env "$DEPLOY_ENV"`. This was tried with the macOS build: it read the properties before and after `upload`, and it ignored `JAVA_TOOL_OPTIONS`.

Through such a proxy, the upload travels in a TLS tunnel (`CONNECT witnyx.example.com:443`): the proxy sees the server's host name, not the key or the files, unless it intercepts TLS with a certificate that this machine's Java trusts. An address on loopback never goes through a proxy.

## The key

- **Where it is read.** Only from the variable `WITNYX_API_KEY`, with surrounding white space removed. There is no option for it, so it never appears on a command line. Without it, nothing is sent.
- **Where it is sent.** Only in the `Authorization: Bearer <key>` header, to the service's endpoint. It is in no part, no URL and no other header, and redirects are never followed.
- **Never shown.** It is never printed, logged, written to a file or put in the upload document. The files of remembered failures are named by a hash of it. The one exception is the hint for a key the service refused: when the key starts with `wxk_`, the hint names its first 12 characters, the prefix that the service itself stores and shows, so you can tell which key it was.
- **Debug logs.** Before it builds its HTTP client, `upload` clears the JDK's HTTP and TLS debug properties, `jdk.httpclient.HttpClient.log`, `jdk.internal.httpclient.debug` and `javax.net.debug`. It also clears `jdk.internal.httpclient.disableHostnameVerification`, so an inherited option cannot make it send the key to a server whose certificate does not match the host. A debugging option passed through `JAVA_TOOL_OPTIONS` therefore cannot print the `Authorization` header into a CI log.
- **Its form.** The CLI checks only that the key is 1 to 256 printable ASCII characters with no space. The service decides whether it is a valid key, so a future key format needs no new CLI.
