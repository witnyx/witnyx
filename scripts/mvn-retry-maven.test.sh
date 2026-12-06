#!/usr/bin/env bash
# Tests scripts/mvn-retry.sh with the real mvn: bash scripts/mvn-retry-maven.test.sh
# scripts/maven-stand-in.java stands in for Maven Central, which answers HTTP 429 to the files that each case names, and
# for Google's mirror of it, which serves them. The test copies the wrapper next to a copy of
# scripts/maven-central-mirror.xml whose only change is the mirror's URL, and Maven reaches the Central stand-in through
# a user settings profile, as setup-java's settings.xml leaves Central in place. Every case starts from an empty local
# repository, so each [ERROR] line comes from the Maven that runs the test: when an update of the runner's Maven words
# them differently, this test fails. Needs mvn and java on the PATH; it uses no network beyond 127.0.0.1.
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
standin=
trap '[ -n "$standin" ] && kill "$standin" 2>/dev/null; rm -rf "$work"' EXIT
failures=0
export GITHUB_ENV="$work/github-env"
unset MVN_RETRY_MIRROR MAVEN_ARGS
# One quick retry instead of the workflows' six, for Maven 3.10 (aether.transport) and Maven 3.9 (aether.connector).
export MAVEN_OPTS="-Daether.transport.http.retryHandler.count=1 -Daether.transport.http.retryHandler.interval=100 -Daether.connector.http.retryHandler.count=1 -Daether.connector.http.retryHandler.interval=100 -Daether.connector.http.retryHandler.serviceUnavailable=429,502,503,504"

# The remote repository: a parent POM, an import POM (BOM), and build extensions, which Maven resolves as it reads the
# project, so the test needs no plugin. ext 1 depends on lib [1,2), a version range that makes Maven read lib's
# maven-metadata.xml, as maven-gpg-plugin's range on Bouncy Castle does in the central job; ext 2 depends on lib [5,6),
# which no version satisfies.
remote="$work/remote/org/example/mvnretry"
pom() { # pom ARTIFACT VERSION PACKAGING [BODY]
  mkdir -p "$remote/$1/$2"
  printf '<project xmlns="http://maven.apache.org/POM/4.0.0">\n  <modelVersion>4.0.0</modelVersion>\n  <groupId>org.example.mvnretry</groupId>\n  <artifactId>%s</artifactId>\n  <version>%s</version>\n  <packaging>%s</packaging>\n%s\n</project>\n' \
    "$1" "$2" "$3" "${4:-}" > "$remote/$1/$2/$1-$2.pom"
}
jar_of() { # jar_of ARTIFACT VERSION
  mkdir -p "$work/empty"
  jar --create --file "$remote/$1/$2/$1-$2.jar" -C "$work/empty" .
}
depends_on_lib() {
  printf '  <dependencies><dependency><groupId>org.example.mvnretry</groupId><artifactId>lib</artifactId><version>%s</version></dependency></dependencies>' "$1"
}
pom parent 1 pom
pom bom 1 pom '  <dependencyManagement><dependencies><dependency><groupId>org.example.mvnretry</groupId><artifactId>lib</artifactId><version>1.0</version></dependency></dependencies></dependencyManagement>'
pom lib 1.0 jar && jar_of lib 1.0
pom ext 1 jar "$(depends_on_lib '[1,2)')" && jar_of ext 1
pom ext 2 jar "$(depends_on_lib '[5,6)')" && jar_of ext 2
cat > "$remote/lib/maven-metadata.xml" <<'EOF'
<metadata><groupId>org.example.mvnretry</groupId><artifactId>lib</artifactId><versioning><latest>1.0</latest><release>1.0</release><versions><version>1.0</version></versions><lastUpdated>20261201000000</lastUpdated></versioning></metadata>
EOF
mkdir -p "$work/project"
cat > "$work/project/pom.xml" <<'EOF'
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <parent><groupId>org.example.mvnretry</groupId><artifactId>parent</artifactId><version>1</version><relativePath/></parent>
  <artifactId>app</artifactId>
  <packaging>pom</packaging>
  <properties><ext.version>1</ext.version></properties>
  <dependencyManagement><dependencies>
    <dependency><groupId>org.example.mvnretry</groupId><artifactId>bom</artifactId><version>1</version><type>pom</type><scope>import</scope></dependency>
  </dependencies></dependencyManagement>
  <build><extensions>
    <extension><groupId>org.example.mvnretry</groupId><artifactId>ext</artifactId><version>${ext.version}</version></extension>
  </extensions></build>
</project>
EOF

# Each case NAME gets HTTP 429 from the Central stand-in for the files that its pattern matches.
log="$work/requests"
java "$here/maven-stand-in.java" "$work/remote" "$work/port" "$log" \
  'all=.' 'parent=parent-1\.pom$' 'bom=bom-1\.pom$' 'extension=ext-1\.jar$' 'range=lib/maven-metadata\.xml$' \
  > "$work/stand-in.out" 2>&1 &
standin=$!
for _ in $(seq 100); do [ -s "$work/port" ] && break; sleep 0.2; done
if ! [ -s "$work/port" ]; then
  echo "FAIL the stand-in did not start"
  sed 's/^/  | /' "$work/stand-in.out"
  exit 1
fi
port=$(cat "$work/port")

# The wrapper's copy, with the mirror settings pointed at the mirror stand-in.
mkdir -p "$work/scripts" "$work/bin"
cp "$here/mvn-retry.sh" "$work/scripts/"
google='https://maven-central.storage-download.googleapis.com/maven2/'
sed "s#<url>$google</url>#<url>http://127.0.0.1:$port/mirror/</url>#" "$here/maven-central-mirror.xml" > "$work/scripts/maven-central-mirror.xml"
if ! grep -q -F "<url>http://127.0.0.1:$port/mirror/</url>" "$work/scripts/maven-central-mirror.xml"; then
  echo "FAIL the mirror settings name $google"
  exit 1
fi
# A stand-in mvn in front of the real one marks the start of each run in the request log.
printf '#!/usr/bin/env bash\necho "run" >> %q\nexec %q "$@"\n' "$log" "$(command -v mvn)" > "$work/bin/mvn"
chmod +x "$work/bin/mvn"

# settings CASE: user settings like setup-java's, plus a profile that sends Central's requests to the stand-in.
settings() {
  local url="http://127.0.0.1:$port/central/$1/"
  cat > "$work/settings-$1.xml" <<EOF
<settings xmlns="http://maven.apache.org/SETTINGS/1.2.0">
  <interactiveMode>false</interactiveMode>
  <servers><server><id>github</id><username>\${env.GITHUB_ACTOR}</username><password>\${env.GITHUB_TOKEN}</password></server></servers>
  <profiles><profile><id>central-stand-in</id>
    <repositories><repository><id>central</id><url>$url</url></repository></repositories>
    <pluginRepositories><pluginRepository><id>central</id><url>$url</url></pluginRepository></pluginRepositories>
  </profile></profiles>
  <activeProfiles><activeProfile>central-stand-in</activeProfile></activeProfiles>
</settings>
EOF
}

# expect NAME CASE CODE RUNS [MAVEN_ARGUMENTS...]: runs the wrapper on the project from an empty local repository, kept
# in $repo, with Central failing as CASE says, and compares its exit code and how often Maven ran. When Maven ran again,
# the runs after the first must have asked the mirror and never Central.
cases=0
expect() {
  local name=$1 case=$2 code=$3 runs=$4 actual actual_runs late_central late_mirror
  shift 4
  cases=$((cases + 1))
  repo="$work/repo-$cases"
  settings "$case"
  : > "$log"
  (cd "$work/project" && MVN_RETRY_WAIT=0 PATH="$work/bin:$PATH" \
    bash "$work/scripts/mvn-retry.sh" -B -s "$work/settings-$case.xml" -Dmaven.repo.local="$repo" "$@" validate) \
    > "$work/out" 2>&1
  actual=$?
  actual_runs=$(grep -c '^run$' "$log")
  late_central=$(awk '/^run$/ { n++ } n > 1 && / \/central\// { c++ } END { print c + 0 }' "$log")
  late_mirror=$(awk '/^run$/ { n++ } n > 1 && /^200 \/mirror\// { c++ } END { print c + 0 }' "$log")
  if [ "$actual" = "$code" ] && [ "$actual_runs" = "$runs" ] && [ "$late_central" = 0 ] &&
     { [ "$runs" = 1 ] || [ "$late_mirror" -gt 0 ]; }; then
    echo "ok   $name"
  else
    echo "FAIL $name"
    printf '  expected: exit %s after %s runs\n  actual:   exit %s after %s runs; after the first run %s requests to Central, %s files from the mirror\n' \
      "$code" "$runs" "$actual" "$actual_runs" "$late_central" "$late_mirror"
    grep -E '^(\[ERROR\]|\[WARNING\] Could not|mvn-retry)' "$work/out" | sed 's/^/  | /'
    failures=$((failures + 1))
  fi
}

mvn -v 2>/dev/null | head -n 1 | sed 's/^/# /'
expect 'Maven runs once when Central answers' none 0 1
expect 'a 429 on every file runs Maven again through the mirror' all 0 2
expect 'a 429 on a parent POM runs Maven again through the mirror' parent 0 2
expect 'a 429 on an import POM runs Maven again through the mirror' bom 0 2
expect 'a 429 on a build extension runs Maven again through the mirror' extension 0 2
expect "a 429 on a version range's metadata runs Maven again through the mirror" range 0 2
expect 'a version range that no version satisfies does not run Maven again' none 1 1 -Dext.version=2
expect 'an artifact that does not exist does not run Maven again' none 1 1 -Dext.version=3

# The job's next step: after a fallback, GITHUB_ENV holds MVN_RETRY_MIRROR=1, and the next step must not ask Central
# again, even for files it already has: those came from the mirror, so Maven would ask Central for them once more.
rm -f "$GITHUB_ENV"
expect 'a fallback in one step' all 0 2
if [ "$(cat "$GITHUB_ENV" 2>/dev/null)" = "MVN_RETRY_MIRROR=1" ]; then
  : > "$log"
  (cd "$work/project" && MVN_RETRY_MIRROR=1 PATH="$work/bin:$PATH" \
    bash "$work/scripts/mvn-retry.sh" -B -s "$work/settings-all.xml" -Dmaven.repo.local="$repo" validate) \
    > "$work/out" 2>&1
  code=$?
  if [ "$code" = 0 ] && [ "$(grep -c '^run$' "$log")" = 1 ] && ! grep -q ' /central/' "$log"; then
    echo "ok   the job's next step goes to the mirror at once and never asks Central"
  else
    echo "FAIL the job's next step goes to the mirror at once and never asks Central"
    printf '  exit %s; requests:\n' "$code"
    sed 's/^/  | /' "$log"
    failures=$((failures + 1))
  fi
else
  echo "FAIL the job's next step goes to the mirror at once and never asks Central"
  echo "  GITHUB_ENV does not hold MVN_RETRY_MIRROR=1:"
  sed 's/^/  | /' "$GITHUB_ENV" 2>/dev/null
  failures=$((failures + 1))
fi

if [ "$failures" -gt 0 ]; then
  echo "mvn-retry-maven.test: $failures failed"
  exit 1
fi
echo "mvn-retry-maven.test: all passed"
