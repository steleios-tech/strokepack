# SFI v2 reader for Java

Reads Sealed Flat Index files (spec: `docs/sfi/README.md`) with the JDK only:
`javax.crypto` for AES-256-CTR, ChaCha20 and HmacSHA256/384/512, HKDF written
out per RFC 5869 over the same HMACs (JDK 24's `javax.crypto.KDF` is still a preview API). No
runtime dependencies; JUnit 5 is test scope only.

```java
byte[] key = KeyFile.parse(Files.readAllBytes(keyPath));     // 64 hex chars + optional \n / \r\n
OpenedIndex opened = SealedIndex.open(Files.readAllBytes(sfiPath), key);
List<Match> top = opened.index().nearest("cat", 10);          // word, m, a
```

`open` checks the header first, then the HMAC tag in constant time
(`MessageDigest.isEqual`) **before** decrypting, and then validates the
decrypted stream in full. All failures throw the checked `SfiException`.
Every failure after the header has the same message, `wrong key or damaged
index file`; `SfiException.reason()` gives the detail (it is only more
specific than `TAG_MISMATCH` for files that carry a valid tag).

## Build and test

Both builds compile the same `src/main/java` and `src/test/java` with
`--release 24 -Xlint:all -Werror` and run the same JUnit 5 suite,
including the conformance vectors in `docs/sfi/vectors.json` for every cipher
suite and the shared key-file cases. `JAVA_HOME` must point at JDK 24 or newer (Maven's enforcer and the
Gradle toolchain refuse anything older; Gradle never downloads a JDK).

```sh
./mvnw -B verify          # Windows: mvnw.cmd -B verify
./gradlew build           # Windows: gradlew.bat build
```

The vectors are found at `../../../docs/sfi/vectors.json`; override with
`-Dsfi.vectors=<path>` (Maven) or edit `tasks.test` (Gradle).

## Versions and supply chain

- `gradle/libs.versions.toml` is the one source of truth for the JUnit
  version; `pom.xml` repeats it in `<junit.version>` and
  `SupportTest.mavenAndGradleAgreeOnTheJunitVersion` fails both builds if
  they differ.
- Maven: every plugin version is pinned in `pluginManagement`; the enforcer
  checks the Maven and Java versions, dependency convergence, duplicate
  dependency declarations and plugin pinning. The wrapper pins Maven
  3.9.16 with `distributionSha256Sum`.
- Gradle: the wrapper pins Gradle 9.9.4 with `distributionSha256Sum`;
  dependencies are locked (`gradle.lockfile`) and verified by SHA-256
  (`gradle/verification-metadata.xml`); a changed artifact fails the build.

Updating:

```sh
./mvnw versions:display-dependency-updates versions:display-plugin-updates
./mvnw wrapper:wrapper -Dmaven=<version>        # then set distributionSha256Sum in
                                                # .mvn/wrapper/maven-wrapper.properties
./gradlew wrapper --gradle-version <v> --gradle-distribution-sha256-sum <sha>
                                                # sha from https://gradle.org/release-checksums/
./gradlew dependencies --write-locks
./gradlew --write-verification-metadata sha256 build
```

After changing the JUnit version, change it in `gradle/libs.versions.toml`
and `pom.xml`, then rewrite the Gradle locks and verification metadata, and
review the diff of `gradle/verification-metadata.xml`.

OWASP dependency-check is not part of the build (it downloads the NVD
database, which is slow and needs an NVD API key to be practical). To run it
on demand:

```sh
./mvnw org.owasp:dependency-check-maven:13.0.0:check -DnvdApiKey=<key>
```

Only test-scope JUnit artifacts are involved; the reader itself has no
dependencies.
