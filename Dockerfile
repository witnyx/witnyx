# The Witnyx image (spec section 7, item 2): the native binary on a distroless base, run as a non-root user, with
# LICENSE and NOTICE in /usr/share/doc/witnyx. Build the shaded JAR on the host first; no Maven runs in the image:
#   mvn -o -q package -DskipTests
#   docker build -t witnyx:dev .
# release.yml builds it from the release JAR for linux/amd64 and linux/arm64, each on a runner of its own
# architecture, smoke-tests the binary it holds, then pushes, signs and attests it. Both base images are pinned by
# digest; Dependabot proposes new ones. The GraalVM version below must equal the java-version that ci.yml and
# release.yml give setup-graalvm: the build stops when the build image carries another one.

# Stage 1: GraalVM Community for JDK 25 compiles the shaded JAR. With -jar, native-image takes the main class from
# the JAR's manifest and reads every META-INF/native-image folder inside the JAR: our reachability metadata and
# picocli's generated files. These are the files the native Maven profile reads from target/classes.
FROM ghcr.io/graalvm/native-image-community:25@sha256:0d936f32bb8acb5bc60c41b33e05f064d7a6aaf36b726538296c54949bd4a3c0 AS build
ARG GRAALVM_VERSION=25.0.2
WORKDIR /build
RUN native-image --version | grep -F "GraalVM CE ${GRAALVM_VERSION}+" \
    || { echo "This build image is not GraalVM CE ${GRAALVM_VERSION}: change its digest and the workflows' java-version together." >&2; exit 1; }
COPY witnyx-cli/target/witnyx-cli-*.jar witnyx.jar
COPY LICENSE NOTICE ./
COPY scripts/notice.sh scripts/check-glibc.sh scripts/
# The options of the native profile in witnyx-cli/pom.xml, plus --static-nolibc: everything except the C library is
# linked in, so the binary needs only glibc from the runtime image. Change both files together.
RUN native-image -H:+ReportExceptionStackTraces -H:EnableURLProtocols=https --static-nolibc \
        -jar witnyx.jar -o witnyx
# The runtime base has glibc 2.36, so the binary must not need a newer one.
RUN bash scripts/check-glibc.sh witnyx 2.36
RUN mkdir doc && cp LICENSE doc/LICENSE && bash scripts/notice.sh build witnyx.jar doc/NOTICE

# Stage 2: only the binary and its notices, on distroless base (glibc and CA certificates; no shell, no package
# manager). The official MCP registry links its entry for `witnyx mcp` to this image by the label
# io.modelcontextprotocol.server.name, which must equal the name in server.json.
FROM gcr.io/distroless/base-debian12:nonroot@sha256:7f0c72cd138b442ae0deeb69c08b1acf5525439ba251a49ad93c320a061567e5
ARG VERSION=dev
LABEL org.opencontainers.image.source="https://github.com/witnyx/witnyx" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.title="Witnyx" \
      org.opencontainers.image.description="Release security check for SBOMs" \
      org.opencontainers.image.version="${VERSION}" \
      io.modelcontextprotocol.server.name="io.github.witnyx/witnyx"
COPY --from=build /build/witnyx /usr/local/bin/witnyx
COPY --from=build /build/doc/ /usr/share/doc/witnyx/
WORKDIR /work
USER nonroot
ENTRYPOINT ["/usr/local/bin/witnyx"]
CMD ["--help"]
