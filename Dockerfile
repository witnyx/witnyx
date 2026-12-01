# The Witnyx image (Plan 4A ruling 17): the native binary on a distroless base, run as a non-root user.
# Build the shaded JAR on the host first; no Maven runs in the image:
#   mvn -o -q package -DskipTests
#   docker build -t witnyx:dev .
# Both base images are pinned by digest; Dependabot proposes new ones. This builds for the machine's own
# architecture only. Multi-arch builds and the push to a registry are Plan 4B.

# Stage 1: GraalVM Community for JDK 25 compiles the shaded JAR. With -jar, native-image takes the main class from
# the JAR's manifest and reads every META-INF/native-image folder inside the JAR: our reachability metadata and
# picocli's generated files. These are the files the native Maven profile reads from target/classes.
FROM ghcr.io/graalvm/native-image-community:25@sha256:0d936f32bb8acb5bc60c41b33e05f064d7a6aaf36b726538296c54949bd4a3c0 AS build
WORKDIR /build
COPY witnyx-cli/target/witnyx-cli-*.jar witnyx.jar
# The options of the native profile in witnyx-cli/pom.xml, plus --static-nolibc: everything except the C
# library is linked in, so the binary needs only glibc from the runtime image. Change both files together.
RUN native-image -H:+ReportExceptionStackTraces -H:EnableURLProtocols=https --static-nolibc \
        -jar witnyx.jar -o witnyx

# Stage 2: only the binary, on distroless base (glibc and CA certificates; no shell, no package manager).
FROM gcr.io/distroless/base-debian12:nonroot@sha256:7f0c72cd138b442ae0deeb69c08b1acf5525439ba251a49ad93c320a061567e5
LABEL org.opencontainers.image.source="https://github.com/witnyx/witnyx" \
      org.opencontainers.image.licenses="Apache-2.0"
COPY --from=build /build/witnyx /usr/local/bin/witnyx
WORKDIR /work
USER nonroot
ENTRYPOINT ["/usr/local/bin/witnyx"]
CMD ["--help"]
