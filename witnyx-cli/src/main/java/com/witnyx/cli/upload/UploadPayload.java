package com.witnyx.cli.upload;

/**
 * The files an upload sends, read and checked. {@code sbomPath} and {@code reportPath} are the paths as the person
 * gave them; {@code reportPath} is null without {@code --report}. {@code sbomFormat} is {@code cyclonedx} or
 * {@code spdx}.
 *
 * <p>{@code report} and {@code reportSha256} are null when no report is sent. {@code reportLeftOut} is the reason, as
 * fixed text that starts with the report's path, when {@code --report} was given but the report is not sent (Plan U
 * ruling 9, step 7); otherwise it is null. The arrays are the bytes as read; they are not copied.
 */
public record UploadPayload(String sbomPath, byte[] sbom, String sbomSha256, String sbomFormat, int componentCount,
                            String reportPath, byte[] report, String reportSha256, String reportLeftOut) {
}
