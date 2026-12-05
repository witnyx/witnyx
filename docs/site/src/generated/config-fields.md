| Field | Type | Description |
|---|---|---|
| `version` | integer | Required. The format version; always 1. |
| `failOn` | string, array of string or null | When to fail the build, as with `--fail-on`. The `--fail-on` flag wins over this. none cannot be combined with other values, and at most one quality: value is allowed (the loader checks the second rule). |
| `product` | object or null | Replaces the product name and version taken from the SBOM; `--product-name` and `--product-version` win over this. |
| `product.name` | string or null |  |
| `product.version` | string, number, boolean or null |  |
| `securityTxtUrl` | string or null | Where security.txt is published. It is fetched only from a public https host; plain http is accepted only for localhost, 127.0.0.1 or \[::1\]. It may not contain a user name, password, query or fragment, because the URL is written into every report. |
| `notAffected` | array of object or null | Vulnerabilities assessed as not affecting the product. An entry counts only when a person approved it. Two entries with the same id (in any letter case) and component are refused by the loader, not by this schema. |
| `notAffected[].id` | string | Required. The vulnerability ID or one of its aliases, e.g. a CVE ID. |
| `notAffected[].component` | string | Required. A package URL; without a version it covers every version. |
| `notAffected[].justification` | string | Required. One of `component_not_present`, `vulnerable_code_not_present`, `vulnerable_code_not_in_execute_path`, `vulnerable_code_cannot_be_controlled_by_adversary`, `inline_mitigations_already_exist`. |
| `notAffected[].note` | string or null |  |
| `notAffected[].assessedBy` | string or null | Who assessed it; an agent writes its own name here. |
| `notAffected[].approvedBy` | string or null | The person who approved the entry. Agents leave it empty. |
| `notAffected[].approvedOn` | string or null | Required when approvedBy is set. |
| `notAffected[].expires` | string | Required. After approvedOn, and at most 12 months after it. |
