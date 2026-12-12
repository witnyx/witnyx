# Security notes

These are the known limits of Witnyx's own protections. Each one needs a condition that Witnyx cannot rule out. Each says what is left of the risk.

## A folder swapped for a link during a run

`init` never writes through a symbolic link. It checks every folder from the repository root down to the file, then creates the file with `CREATE_NEW`, which fails if anything appeared at that path in the meantime. Java has no `openat`, so the check and the write cannot share one open folder. A process on the same machine that can write to the repository could swap a parent folder for a link between the check and the write. The file would then be created where the link points.

The repository files that `check` reads have the same gap, in two forms. The manifest files are walked without following links, and there is no per-file real-path check. The config file, `SECURITY.md`, `.well-known/security.txt` and an SBOM it finds by itself have their real path checked inside the repository, and each is then opened without following a link in its last part.

The last path component has its own variants. A local process could swap the last component of any file `check` reads (the config file, `SECURITY.md`, `security.txt`, a manifest, or the discovered SBOM) for a FIFO or for a hard link between the check and the open. `NOFOLLOW_LINKS` stops neither: it refuses only a symbolic link, and a FIFO or a hard link is not one.

All of these need a local process racing Witnyx while it runs. A committed link that leads outside the repository is caught by the checks. Links that stay inside it are deliberately followed for the config file, `SECURITY.md` and `security.txt`.

## The MCP server's folder

`witnyx mcp` reads and writes only inside its folder: the real path of `--repo-dir`, or of the folder it starts in. An agent can be steered by text it reads, so tool arguments are untrusted. Every `sbom` and `repoDir` argument must resolve, after links and `..`, to a real path inside the folder; any other path is a tool error, and nothing is read or written. The folder must be a repository: `mcp` refuses the file-system root, the home folder and any folder that contains the home folder, such as `/Users` or `/home`, where this protects nothing.

The parent-folder race of `init` above applies to the `repoDir` of `check_sbom` and `propose_not_affected` (and of `explain_finding`, which runs the same check). It is checked once and then used, so a local process that can write to the repository could swap a folder for a link between the check and the use. The `sbom` argument has the same gap. Its real path is checked inside the folder and then opened without following a link in its last part, as an SBOM that `check` finds by itself is, so a link put in place of the file afterwards is refused, but a parent folder swapped for a link in between is still followed.

## DNS rebinding

A security.txt URL taken from `.witnyx.yml` is fetched only when its host resolves to public addresses. The HTTP client resolves the host again when it connects, and DNS can answer differently the second time.

Only https URLs are fetched, so a server on a private address would also need a valid certificate for the public host name. What is left is a signal: whether the fetch failed, and with which error, can tell the config file's author whether something answers at a private address.

A URL given with `--security-txt-url` or `--security-md-url` is not checked this way, because the person running the check chose it.

## A secret in a URL's path

The report names the security.txt and SECURITY.md URLs as given, and reports are published: as SARIF in code scanning, as files, and through `witnyx upload`. So a URL with a user name or password, a query or a fragment is refused, and the error shows the URL without them. A token can still stand in the path, as in a secret gist address. Witnyx cannot tell such a path from a public one, and the URL is the operator's choice, so it is written as given.

## A proxy hides the address

When Java is set to use a proxy for the URL, for example with the `https.proxyHost` system property, the proxy resolves the host name. Witnyx then cannot check the address. A security.txt URL from `.witnyx.yml` is not fetched in that case, and the report says why. Pass the URL with `--security-txt-url` to fetch it through the proxy.

## Offline runs use only the cache

`--offline` reads CISA KEV, ENISA's exploited list and endoflife.date from the cache that `witnyx cache update` fills. A source with no cached copy fails, and the report names it with the reason. OSV has no offline copy, so an offline check is always incomplete.

An incomplete check exits 0 unless a `--fail-on` rule triggers. Add `--strict` when an incomplete check must fail the build: it then exits 2.

For an air-gapped machine, run `witnyx cache update --cache-dir <folder>` where there is network, copy the folder across, and pass the same `--cache-dir` to `check --offline`. `witnyx version --cache-dir <folder>` shows how old each cached copy is.

## Large SBOMs

An SBOM that `check` finds by itself, or that an agent names through `witnyx mcp`, is read only when it is at most 256 MiB. An SBOM path or standard input that the operator gives has no limit, because it may be a pipe whose size is not known in advance, such as `<(syft dir:. -o cyclonedx-json)`. A very large file given that way is read whole into memory.

Every SBOM, however it is given, is read only while it holds at most 16 million values (JSON tokens, or XML elements, attributes, namespace declarations and pieces of text), each of at most 20 million characters. Its tree is built as it is read, so it never holds more: an SBOM of tiny values, such as a JSON array of empty objects, could otherwise need many times its size in memory. Real SBOMs reach the count at about 350 MB of JSON or 270 MB of XML. Refs, attribute names or package URLs that a hostile SBOM makes share one hash code, a package URL with millions of slashes, and an SPDX document that describes many elements all take time in proportion to their size.
