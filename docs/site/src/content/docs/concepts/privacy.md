---
title: Privacy
description: Every address witnyx contacts, what each request carries, what it keeps on your machine, why nothing reaches Witnyx, and where upload sends when you run it.
---

`witnyx` runs on your machine. To check a software bill of materials (SBOM), it sends the package IDs and versions of your components to OSV, a public vulnerability database, and downloads three public lists. During a check, nothing else from the SBOM leaves your machine and nothing reaches Witnyx. `witnyx upload` sends only to a server you name, and there is no telemetry. This page lists every request.

## What `check` sends

A check makes these requests, all over HTTPS:

| Request | What it carries |
|---|---|
| `POST https://api.osv.dev/v1/querybatch` | The package URL, with its version, of each component that has one, at most 1,000 per request |
| `GET https://api.osv.dev/v1/vulns/<id>` | One vulnerability ID that OSV returned, such as `GHSA-jfh8-c2jp-5v3q` |
| `GET https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` | Nothing about your software: the whole list is downloaded |
| `GET https://euvdservices.enisa.europa.eu/api/kev/dump` | Nothing about your software: the whole list is downloaded |
| `GET https://endoflife.date/api/v1/products/full` | Nothing about your software: every product is downloaded |

For an SBOM that lists `log4j-core` 2.14.1 and `@angular/core` 17.0.0, this is the whole body that OSV receives:

```json title="POST https://api.osv.dev/v1/querybatch"
{"queries":[{"package":{"purl":"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"}},{"package":{"purl":"pkg:npm/%40angular/core@17.0.0"}}]}
```

The SBOM gave `log4j-core` the package URL `pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1?type=jar`: qualifiers such as `?type=jar` are left out. When OSV has more results for a package than fit in one answer, a follow-up request repeats that package URL with OSV's page token.

Nothing else from the SBOM leaves your machine: not the file, its name or path, the product it describes, or the hashes, licences and suppliers of its components. A component without a package URL that includes a version is not sent at all. Neither is anything from your repository, your config file or your environment.

Every request carries the header `User-Agent: witnyx/<version> (+https://witnyx.dev)`, which names the version of `witnyx` you run. As with any HTTPS request, each server also sees your IP address.

When fewer requests are made:

- The three lists are downloaded only when the cached copy is missing or at least 24 hours old. [The cache](/concepts/how-it-works#the-cache) explains the rules.
- With `--offline`, `check` makes no request at all. OSV is skipped, so the check is incomplete; [Complete and incomplete checks](/concepts/how-it-works#complete-and-incomplete-checks) says what that means.
- No option points these requests at another address. The options that exist for the project's tests accept only addresses on your own machine.

### security.txt

The [Disclosure](/findings/disclosure) check reads `.well-known/security.txt` from your repository, with no request. Only when you give a URL, with `--security-txt-url` or [`securityTxtUrl`](/config#securitytxturl) in `.witnyx.yml`, does `check` fetch that one file:

- It is a `GET` of that URL, with the same `User-Agent`. It carries nothing about the SBOM or the repository.
- The URL must use `https`; plain `http` is accepted only for an address on your own machine. Redirects are never followed, so the request cannot be sent on to another host, and at most 32 KiB of the answer is read.
- The report names the URL, so it may not contain a user name or password, a query or a fragment: a token in any of them would be published with the report. Such a URL stops the check before any request, and the error does not repeat those parts.
- A URL from `.witnyx.yml` is part of the repository, which a pull request can change. It is fetched only when no proxy would carry the request and every address of its host is public, so its host name is looked up in DNS first.
- With `--offline`, the URL is never fetched.

### SECURITY.md

The [Disclosure](/findings/disclosure) check reads `SECURITY.md` from your repository, with no request. Only when the repository has none and you give a URL with `--security-md-url` does `check` fetch that one file, under the rules of a `security.txt` URL given with `--security-txt-url`: a `GET` with the same `User-Agent` that carries nothing about the SBOM or the repository, `https` only, no user name, password, query or fragment, no redirects, and at most 64 KiB read. With `--offline`, the URL is never fetched.

## What other commands send

- `witnyx cache update` downloads the three lists, from the same three addresses as `check`, whatever the age of the cached copies. It sends nothing to OSV.
- `witnyx mcp` makes the requests of `check` when an agent calls its `check_sbom` tool, or its `explain_finding` tool when the session has no report for that SBOM yet; its other tools make none.
- `witnyx init`, `witnyx schema` and `witnyx version` make no request.
- `witnyx upload` is the only command that sends your SBOM anywhere, and only to the server you name. See the next section.

## What `upload` sends to your server

`witnyx upload` sends something only when it has the address of your server and a key. The address comes from `--api-url`, or else from the variable `WITNYX_API_URL`; the key comes from the variable `WITNYX_API_KEY`. There is no default server: without an address, or without a key, `upload` sends nothing and reads no file.

The address must be `https`; `http` is accepted only for an address on this machine. A refused address is never printed; an accepted one appears only as its host and port in the lines `upload` prints, and as `endpoint` in the agent document.

With both, [`upload`](/reference/commands/upload) sends one `POST` to `/api/v1/deploys` at that address, and repeats it at most twice when the server cannot have recorded it. The request carries:

- the key, in the `Authorization` header only;
- the bytes of the SBOM file you name with `--sbom`;
- with `--report`, the report that `check` wrote for that SBOM, unchanged; it holds the path of the SBOM that `check` read, in `sbom.path`;
- the environment (`--env`), the event (`--event`), the commit when there is one (`--commit`, else a commit variable your CI sets), the time on your machine, and the name and version of `witnyx`;
- the earlier uploads with the same key that failed and were remembered in the cache folder: for each, when it failed, its environment, event, commit and the reason.

The file names in the request are fixed, so the paths of your files are not sent, except for `sbom.path` inside a report. No host name, user name or other environment variable is sent. The upload contract, `docs/upload-contract-v1.md` in the repository, lists every part and header.

## No telemetry

`witnyx` has no telemetry. It does not count runs, report errors or look for updates, and it has no switch for any of these because there is nothing to switch off. The requests on this page are all it makes.

## Where Witnyx keeps files

The cache folder is `--cache-dir`, or without it:

| System | Cache folder |
|---|---|
| Any, when `XDG_CACHE_HOME` is set | `$XDG_CACHE_HOME/witnyx` |
| macOS | `~/Library/Caches/witnyx` |
| Windows | `%LOCALAPPDATA%\witnyx\cache` |
| Linux and others | `~/.cache/witnyx` |

`witnyx version` prints the folder as "Cache folder". It holds:

- `cisa-kev.json`, `enisa-euvd-kev.json` and `endoflife-products-full.json`: copies of the three public lists, nothing about your projects;
- `uploads/`, once you use `upload`: the failed uploads it remembers, each with when it failed, its environment, event, commit and reason. A file there is named after a hash of the key; the key itself is never written.

Reports go only to the files you name with `--output`. Delete the cache folder at any time: the next run downloads the lists again, and only the remembered upload failures are lost.

**See also:** [Connect the MCP server](/guides/mcp), whose tools make the requests of `check`; [Your own server](/cloud); and [Work offline](/guides/offline).

## This site

This documentation is a static site, served by Cloudflare Pages. The site's own pages set no cookies, run no analytics and load nothing from another host: the fonts and the search index come from the site itself. Your browser keeps two settings on your device and sends them nowhere: the colour theme you choose (in `localStorage`) and which sidebar groups are open (in `sessionStorage`). To deliver each page, Cloudflare processes the request, including your IP address, as the website's [privacy notice](https://witnyx.dev/privacy) describes.
