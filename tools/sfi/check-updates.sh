#!/usr/bin/env bash
# Reports outdated pins and known vulnerabilities for every SFI reader.
# Read-only: it never upgrades, edits a pin, or rewrites a lockfile.
# Network: only the package registries and the official release feeds.
#
#   bash tools/sfi/check-updates.sh            all languages
#   bash tools/sfi/check-updates.sh go rust    only those
#
# Exit status: 0 = no audit found a vulnerability (updates may still be
# available), 1 = at least one audit failed, 2 = bad usage.
# After any upgrade: read the changelog, re-pin checksums, and run every
# reader's tests against docs/sfi/vectors.json.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SFI="$ROOT/tools/sfi"
ALL=(ts python go rust php java)
export PATH="$PATH:/c/Program Files/Go/bin:$HOME/go/bin:$HOME/.cargo/bin"

declare -a SUMMARY=()
AUDIT_FAILED=0

say() { printf '\n=== %s ===\n' "$*"; }
have() { command -v "$1" >/dev/null 2>&1; }
note() { SUMMARY+=("$1: $2"); }

# run <label> <cmd...>: shows output; never stops the script.
run() {
	local label=$1
	shift
	printf -- '--- %s\n' "$label"
	"$@"
	local s=$?
	[ $s -ne 0 ] && printf -- '    (exit %d)\n' "$s"
	return $s
}

# audit <lang> <label> <cmd...>: a failing audit fails the whole script.
audit() {
	local lang=$1
	shift
	if run "$@"; then
		note "$lang" "audit clean"
	else
		note "$lang" "AUDIT FAILED ($1)"
		AUDIT_FAILED=1
	fi
}

# latest <url>: fetches a small release feed (fails quietly offline).
latest() { curl -fsS --max-time 15 "$1" 2>/dev/null; }

check_ts() {
	say "TypeScript (Bun) - repo root"
	pushd "$ROOT" >/dev/null || return
		run "bun outdated" bun outdated
		audit ts "bun audit" bun audit
	popd >/dev/null
	echo "bun: $(bun --version) installed"
}

check_python() {
	say "Python - tools/sfi/python (needs: cryptography)"
	local py=python
	have python3 && ! have python && py=python3
	echo "cryptography: $("$py" -c 'import cryptography; print(cryptography.__version__)' 2>/dev/null || echo 'not installed') installed, latest $(latest 'https://pypi.org/pypi/cryptography/json' | "$py" -c 'import json,sys; print(json.load(sys.stdin)["info"]["version"])' 2>/dev/null || echo '?')"
	if have pip-audit; then
		audit python "pip-audit" pip-audit
	else
		note python "skipped audit (pip install pip-audit)"
	fi
}

check_go() {
	local dir="$SFI/go"
	say "Go - tools/sfi/go"
	[ -f "$dir/go.mod" ] || { note go "skipped (no go.mod yet)"; return; }
	have go || { note go "skipped (go not on PATH)"; return; }
	echo "go: $(go env GOVERSION) installed, latest $(latest 'https://go.dev/VERSION?m=text' | head -1)"
	pushd "$dir" >/dev/null || return
		run "go list -m -u all" go list -m -u all
		if have govulncheck; then
			audit go "govulncheck" govulncheck ./...
		else
			note go "skipped audit (go install golang.org/x/vuln/cmd/govulncheck@latest)"
		fi
	popd >/dev/null
}

check_rust() {
	local dir="$SFI/rust"
	say "Rust - tools/sfi/rust"
	[ -f "$dir/Cargo.toml" ] || { note rust "skipped (no Cargo.toml yet)"; return; }
	pushd "$dir" >/dev/null || return
		# Exact '=' pins: --dry-run shows only lockfile drift; cargo-outdated
		# shows newer versions beyond the pins.
		run "cargo update --dry-run" cargo update --dry-run
		if cargo outdated --version >/dev/null 2>&1; then
			run "cargo outdated" cargo outdated --root-deps-only
		else
			note rust "no cargo-outdated (cargo install cargo-outdated)"
		fi
		if cargo audit --version >/dev/null 2>&1; then
			audit rust "cargo audit" cargo audit
		else
			note rust "skipped audit (cargo install cargo-audit)"
		fi
	popd >/dev/null
}

check_php() {
	local dir="$SFI/php"
	say "PHP - tools/sfi/php"
	[ -f "$dir/composer.json" ] || { note php "skipped (no composer.json yet)"; return; }
	pushd "$dir" >/dev/null || return
		run "composer outdated --direct" composer outdated --direct --no-interaction
		audit php "composer audit" composer audit --no-interaction
	popd >/dev/null
}

check_java() {
	local dir="$SFI/java"
	say "Java - tools/sfi/java (Maven + Gradle)"
	[ -d "$dir" ] || { note java "skipped (no java folder yet)"; return; }
	# The reader needs JDK 24; JAVA_HOME may point at an older JDK.
	local jdk24="/c/Program Files/Java/jdk-24"
	[ -d "$jdk24" ] && export JAVA_HOME="$jdk24"
	pushd "$dir" >/dev/null || return
		if [ -f pom.xml ] && [ -f mvnw ]; then
			echo "maven latest: $(latest 'https://repo.maven.apache.org/maven2/org/apache/maven/apache-maven/maven-metadata.xml' | grep -o '<version>[^<]*' | sed 's/<version>//' | grep -viE 'alpha|beta|rc' | sort -V | tail -1) (stable)"
			grep -h '^distributionUrl' .mvn/wrapper/maven-wrapper.properties 2>/dev/null | sed 's/^/maven pinned: /'
			run "maven dependency + plugin updates" ./mvnw -B -q \
				org.codehaus.mojo:versions-maven-plugin:2.26.0:display-dependency-updates \
				org.codehaus.mojo:versions-maven-plugin:2.26.0:display-plugin-updates
		else
			note java "no Maven wrapper yet"
		fi
		if [ -f gradlew ]; then
			echo "gradle latest: $(latest 'https://services.gradle.org/versions/current' | grep -o '"version" *: *"[^"]*"' | head -1)"
			grep -h '^distributionUrl' gradle/wrapper/gradle-wrapper.properties 2>/dev/null | sed 's/^/gradle pinned: /'
			[ -f gradle/libs.versions.toml ] && sed -n '/^\[versions\]/,/^\[/p' gradle/libs.versions.toml
		else
			note java "no Gradle wrapper yet"
		fi
		echo "java: $("$JAVA_HOME/bin/java" -version 2>&1 | head -1)"
		note java "audit: run OWASP dependency-check manually (downloads the NVD, slow)"
	popd >/dev/null
}

targets=("$@")
[ ${#targets[@]} -eq 0 ] && targets=("${ALL[@]}")
for t in "${targets[@]}"; do
	case "$t" in
	ts | python | go | rust | php | java) "check_$t" ;;
	*)
		echo "unknown language: $t (use: ${ALL[*]})" >&2
		exit 2
		;;
	esac
done

say "Summary"
for line in "${SUMMARY[@]}"; do echo "  $line"; done
echo
if [ $AUDIT_FAILED -eq 1 ]; then
	echo "At least one audit failed: triage before upgrading anything."
	exit 1
fi
echo "No audit failures. Any updates above are optional: read the changelog, re-pin, re-run the vector tests."
