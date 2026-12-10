---
title: Your own server
description: Run the Witnyx server on your own machine, and send it each deploy with witnyx upload.
---

The Witnyx server keeps a record of what you deployed and what was known about it.
Your CI sends each deploy's software bill of materials (SBOM) with `witnyx upload`.
The server adds it to an append-only, hash-chained record, with what the public sources (OSV, the NVD, ENISA's EUVD, and CISA's and ENISA's lists of exploited vulnerabilities) said about its components, and when.
Every hour it timestamps the record with an RFC 3161 service of your choice.
It emails alerts about new findings, and exports a dossier of a service's record.

It is open source under Apache-2.0, in [`witnyx/server`](https://github.com/witnyx/server), and you run it yourself: nothing goes to Witnyx.

## Try it on your machine

The demo has sample data and a recording of the sources, and runs on your own machine with Docker.

```bash
git clone https://github.com/witnyx/server
cd server
docker compose -f compose.demo.yaml up
```

Open `http://127.0.0.1:8080` and sign in with the code from the log line `demo: sign in with code <code>`.

- It listens on `127.0.0.1` only. Do not publish it anywhere else: the code is then its only guard.
- If port 8080 is taken, start it with `WITNYX_DEMO_PORT=8081 docker compose -f compose.demo.yaml up`, and open that port.
- Use Firefox, Chrome or another Chromium browser. The sign-in fails in Safari 27, which keeps none of the demo's `Secure` cookies over plain `http://127.0.0.1`.

## Run it on a server

To run the server for your own deploys, follow the guide [Run your own Witnyx server](https://github.com/witnyx/server/blob/main/docs/self-host.md).
It makes the first workspace and an upload key (`key-create`).
Its section [Known limits in 0.1.0](https://github.com/witnyx/server/blob/main/docs/self-host.md#known-limits-in-010) says what the first version does not do.

## Send each deploy from CI

`witnyx upload` needs `witnyx` 0.5.0 or later, the server's address and a key.
It reads the address from `--api-url`, or else from `WITNYX_API_URL`, and the key from `WITNYX_API_KEY`.
The address is not secret. The key is.
When the server uses a CA of your own, the guide's section [Your own CA](https://github.com/witnyx/server/blob/main/docs/self-host.md#your-own-ca) shows how to make `witnyx` trust it.

### GitHub Actions

Add this step to the job that deploys, after the deploy.
The step still needs the report that the check wrote. The job needs `witnyx` on its `PATH`, `bom.json` and `witnyx-report.json`: [GitHub Actions](/ci/github-actions) shows how to install `witnyx` and write the report.
Make `WITNYX_API_URL` a configuration variable (`vars`) and `WITNYX_API_KEY` a secret (`secrets`) of the repository.

```yaml
      - name: Record the deploy
        env:
          WITNYX_API_URL: ${{ vars.WITNYX_API_URL }}
          WITNYX_API_KEY: ${{ secrets.WITNYX_API_KEY }}
        run: |
          witnyx upload --sbom "bom.json" --report "witnyx-report.json" --env "production"
```

### GitLab CI

Add `WITNYX_API_URL` and `WITNYX_API_KEY` as CI/CD variables in the project's settings, and set the key's visibility to Masked.
GitLab can mask it: a key is one line of letters, digits, `-` and `_`.
The address is not secret.

This job needs `bom.json` and `witnyx-report.json` from the check job, as artifacts.
The check job of [GitLab CI](/ci/gitlab) keeps only the reports, so add `bom.json` to its `artifacts: paths`.

```yaml
record-deploy:
  stage: deploy
  image: ubuntu:24.04
  variables:
    WITNYX_VERSION: "0.6.0"
  cache:
    key: witnyx-upload
    paths:
      - .witnyx-cache/
    when: always
  before_script:
    - apt-get update
    - apt-get install --yes --no-install-recommends ca-certificates curl
    - mkdir -p /tmp/witnyx
    - curl -fsSL -o /tmp/witnyx/witnyx-linux-x64 "https://github.com/witnyx/witnyx/releases/download/v${WITNYX_VERSION}/witnyx-linux-x64"
    - curl -fsSL -o /tmp/witnyx/SHA256SUMS "https://github.com/witnyx/witnyx/releases/download/v${WITNYX_VERSION}/SHA256SUMS"
    - (cd /tmp/witnyx && sha256sum --check --ignore-missing SHA256SUMS)
    - install -m 0755 /tmp/witnyx/witnyx-linux-x64 /usr/local/bin/witnyx
  script:
    - |
      witnyx upload --sbom "bom.json" --report "witnyx-report.json" --env "production" --cache-dir ".witnyx-cache"
```

Give `record-deploy` the same `rules` as the job that deploys, so that it records only the pipelines that deploy.

A failed upload prints a warning and exits 0, unless `--require-upload` is given.
The tool remembers a failed upload in its cache folder (`--cache-dir`) and reports it with the next upload that succeeds, so keep that folder between CI runs.
The guide's section [Send each deploy](https://github.com/witnyx/server/blob/main/docs/self-host.md#send-each-deploy) also gives the rules for the address and which environments are checked.
[Privacy](/concepts/privacy) and [`witnyx upload`](/reference/commands/upload) list exactly what an upload sends.
