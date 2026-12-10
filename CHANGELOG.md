# Changelog


## Unreleased - 2026-12-10


♻️ refactor LinuxKeyringStrategy: Preserve primary exceptions when freeing libsecret pointers
- LinuxKeyringStrategy:
  - Add freeSecret(MemorySegment) and freeSecretQuietly(MemorySegment, Throwable) with Javadocs.
  - Update retrieve(char[]) and exists(char[]) to track failures and free returned secret pointers in finally while keeping zeroFill(keySeg).
  - Guard null pointers in freeGError(MemorySegment) and validate arguments in lookup(Arena, MemorySegment, String).
- Tests pass.

([40be4c1477cd2b9](https://github.com/Lob2018/native-vault/commit/40be4c1477cd2b9ba426b65d3f11af30ae6c12d8))

🔧 chore pom.xml: Bump project version to 0.1.2

([5bece5aa3f960da](https://github.com/Lob2018/native-vault/commit/5bece5aa3f960daf3742c550912e4e1c73092b61))

📚 docs Doxygen

([3d64e484db99ab9](https://github.com/Lob2018/native-vault/commit/3d64e484db99ab9971a59f08c422ba46358eb9f4))

♻️ refactor AbstractVaultStrategy, LinuxKeyringStrategy, NativeVaultITest, AbstractVaultStrategyBoundaryITest: Reject NUL characters uniformly across vault inputs
- AbstractVaultStrategy:
  - Add validateSecret(char[]) checking null, empty, NUL characters, and platform byte limits.
  - Extract private static rejectNulChar(char[], String) and use it in validateName and validateSecret.
  - Update Javadoc for validateName and rejectNulChar.
- LinuxKeyringStrategy:
  - Pass &quot;Schema&quot; instead of &quot;Schema name&quot; to validateName in constructor and buildLabel.
  - Update Javadoc for constructor and buildLabel.
- NativeVaultITest:
  - Add givenNulInNamespaceKeyOrSecret_whenUsed_thenThrowException testing single and middle NUL characters in namespace, key, and secret.
- AbstractVaultStrategyBoundaryITest:
  - Add DEFAULT_NAMESPACE, namespaceCopy(), wipe(char[]...), and createPlatformStrategy().
  - Add NUL validation tests for name, key, and secret and wipe sensitive char arrays in finally blocks.
- Tests pass.

([a0ce6a1c2dfb1a9](https://github.com/Lob2018/native-vault/commit/a0ce6a1c2dfb1a94f0fa50f7784ef250658c61c0))

🔧 chore pom.xml: Bump project version to 0.1.1

([0609565367d8ec7](https://github.com/Lob2018/native-vault/commit/0609565367d8ec725eeea6517553a5927a5a243f))

🐛 fix release.yml: Fix test_macos_x86_64 job reference
- release.yml :
    - Fix test_macos_x86_64 dependency name in release job needs list
- Tests pass

([faed01423a6da68](https://github.com/Lob2018/native-vault/commit/faed01423a6da6831a299d7f3a72c521b37524a0))

🔧 chore junit, spotbugs-annotations, commons-lang3, spotless-maven-plugin, spotbugs-maven-plugin, spotbugs, maven-compiler-plugin, plantuml, maven-deploy-plugin, maven-javadoc-plugin, maven-source-plugin, maven-surefire-plugin, jacoco-maven-plugin, git-changelog-maven-plugin, exec-maven-plugin: Bump the maven-dependencies

([da692c0af7549c6](https://github.com/Lob2018/native-vault/commit/da692c0af7549c604fa7f12199c78de325bb7f65))

🐛 fix connectedMode.json, pom.xml: Fix missing sonar.organization in SonarCloud analysis
- connectedMode.json, pom.xml :
    - Add connectedMode.json with sonarCloudOrganization lob2018 and projectKey Lob2018_native-vault
    - Add sonar.host.url property set to https://sonarcloud.io in pom.xml
    - Add sonar.organization property set to lob2018 in pom.xml
- Tests pass

([d9935cc0b7c0835](https://github.com/Lob2018/native-vault/commit/d9935cc0b7c08355204e90ca4708b868e5dba526))

✅ test NativeVaultITest, AbstractVaultStrategyBoundaryITest: Expand multi-secret CRUD integration tests and strategy boundary tests
- NativeVaultITest :
	- Add SECOND_KEY via appendTwo and test CRUD operations across two secrets
	- Clean up keys before and after each test and wipe retrieved char buffers
- AbstractVaultStrategyBoundaryITest :
	- Add boundary and helper tests for validation, memory zeroing, decoding, allocation, concatenation, and nativeFailure
- Tests pass.

([aa066809fc12ad4](https://github.com/Lob2018/native-vault/commit/aa066809fc12ad441022d69dd850c6677b347e9d))

🔧 chore maven-wrapper.properties, .sdkmanrc: Bump Maven version to 3.10.2
- maven-wrapper.properties :
  - Update distributionUrl from apache-maven-3.9.16-bin.zip to apache-maven-3.10.2-bin.zip
- .sdkmanrc :
  - Update maven from 3.9.16 to 3.10.2
- Tests pass.

([724e14b465ab170](https://github.com/Lob2018/native-vault/commit/724e14b465ab1707aeb3bf73c6ed5e0d9e0f1995))

🐛 fix .snyk, .sonarcloud.properties: Remove trailing spaces from workflow filenames
- Tests pass.

([5517f65c7213b60](https://github.com/Lob2018/native-vault/commit/5517f65c7213b60a29e0924dc3b0f334a55b9eaf))

🐛 fix osv-scanner-scheduled.yml, qodana_code_quality.yml: Remove trailing spaces from workflow filenames
- osv-scanner-scheduled.yml :
  - Rename from osv-scanner-scheduled.yml  to osv-scanner-scheduled.yml
- qodana_code_quality.yml :
  - Rename from qodana_code_quality.yml  to qodana_code_quality.yml
- Tests pass.

([376663aa5986965](https://github.com/Lob2018/native-vault/commit/376663aa5986965f7ff7f92ae28e7ffe0ecd4ce0))

📚 docs Doxygen

([34936042c5943f0](https://github.com/Lob2018/native-vault/commit/34936042c5943f0aad08c8fbd0916cb95d12f302))

👷 ci release.yml: Update Linux tests, D-Bus session, and SonarCloud job
- release.yml :
    - Fix YAML indentation under steps across all jobs
    - Install libsecret-1-0, dbus-x11, and gnome-keyring on Linux runner
    - Run Maven verification and SonarCloud analysis inside dbus-run-session with unlocked gnome-keyring-daemon
    - Merge Linux test execution into sonarcloud_test_linux job and update downstream job dependencies
- Tests pass

([082dd413c1a4f93](https://github.com/Lob2018/native-vault/commit/082dd413c1a4f932080c301cbad0582be95ba080))

📚 docs Doxygen

([68f26233315ebb4](https://github.com/Lob2018/native-vault/commit/68f26233315ebb4ac9e2bc59a9bf1bf714ff95c0))

🛠️ build dependabot.yml,codeql.yml,openssf_score_card.yml,osv-scanner-scheduled.yml,qodana_code_quality.yml,release.yml,_template__of_JUnit.xml,sonarlint.xml,.snyk,.sonarcloud.properties,CHANGELOG.md,jreleaser.yml,mvnw,pom.xml,module-info.java: Configure CI/CD, JReleaser, quality gates, and project metadata for release readiness
- dependabot.yml :
  - Add weekly dependency updates for maven and github-actions ecosystems
- codeql.yml :
  - Add CodeQL Java analysis workflow on push, pull_request, and weekly schedule
- openssf_score_card.yml :
  - Add OpenSSF Scorecard workflow on main push, branch_protection_rule, and weekly schedule
- osv-scanner-scheduled.yml :
  - Add OSV-Scanner scheduled and main/develop push workflow
- qodana_code_quality.yml :
  - Add Qodana code quality workflow on main/develop push, pull_request, and workflow_dispatch
- release.yml :
  - Add main push workflow with sequential SonarCloud gate, parallel Linux/Windows/macOS/macOS-x86_64 tests, and JReleaser release job
- _template__of_JUnit.xml :
  - Update JUnit run configuration template
- sonarlint.xml :
  - Add SonarLint project binding for Lob2018_native-vault
- .snyk :
  - Exclude docs directory from Snyk scanning
- .sonarcloud.properties :
  - Configure SonarCloud project settings, source/test paths, exclusions, and JaCoCo XML report path
- CHANGELOG.md :
  - Update changelog entries under Unreleased
- jreleaser.yml :
  - Configure native-vault project metadata, AGPL-3.0 license, author Lob2018, and GitHub release settings with conventional-commits changelog
- mvnw :
  - Make Maven wrapper executable
- pom.xml :
  - Add description, URL, and AGPL-3.0 license metadata
  - Add jreleaser.version property set to 1.27.0
  - Configure maven-deploy-plugin staging repository, maven-javadoc-plugin, maven-source-plugin, and jreleaser-maven-plugin
- module-info.java :
  - Add Javadoc comment to fr.softsf.vault module declaration
- Tests pass.

([12771eccba901cb](https://github.com/Lob2018/native-vault/commit/12771eccba901cb1b08296a076a8d16c112532ac))

📚 docs Doxygen and sync class diagram with derived Linux label

([548da8b04aa7b93](https://github.com/Lob2018/native-vault/commit/548da8b04aa7b934382d1f162730b2b2a32cc76b))

📚 docs Doxygen

([2267ebe4264e663](https://github.com/Lob2018/native-vault/commit/2267ebe4264e6639d3744f07c31db1f15110d74d))

♻️ refactor LinuxKeyringStrategy, Linux.jpg: Derive bounded libsecret item label from schema name, and update Linux visual with it
- LinuxKeyringStrategy :
  - Add MAX_LABEL_CHARS constant and buildLabel method to produce a sanitized label from schemaName without secret keys or suffix
  - Remove LABEL_SUFFIX constant and update constructor and Javadocs
- Linux.jpg :
  - Update Linux keyring UI visual to reflect the derived item label
- Tests pass

([6cce9c276648101](https://github.com/Lob2018/native-vault/commit/6cce9c27664810130276a6230a15ed6b589e63f2))

📚 docs README.md: Document stored secret fields across platforms
- README.md :
  - Add Secret column to platform visual inspection table
  - Update Windows TargetName mapping to &lt;namespace&gt;.&lt;key&gt; across Namespace and Key columns
  - Set platform secret fields to libsecret item password, kSecValueData, and CredentialBlob
- Tests pass.

([27f4f1f57e5b855](https://github.com/Lob2018/native-vault/commit/27f4f1f57e5b855b73bd65308623e3ff7269cc03))

📚 docs Doxygen

([fd7be8fc8ebcaae](https://github.com/Lob2018/native-vault/commit/fd7be8fc8ebcaae55ffedb7b0001c8427f8fb6c2))

♻️ refactor NativeVault, AbstractVaultStrategy, LinuxKeyringStrategy, MacKeychainStrategy, WindowsCredentialManagerStrategy: Harden input validation, zero-fill sensitive buffers, and document guards
- NativeVault :
  - Add &#x60;RESERVED_KEY_PREFIX_CHARS&#x60; constant and &#x60;startsWithReservedPrefix&#x60; helper to avoid &#x60;String&#x60; allocation on key validation
  - Refactor &#x60;checkReservedKey&#x60; to accept &#x60;char[]&#x60; and validate null/empty/reserved prefix
  - Use &#x60;Objects.isNull&#x60;, &#x60;Objects.nonNull&#x60;, and &#x60;Objects.toString&#x60; for null-safe checks and OS detection
  - Zero-fill retrieved &#x60;char[]&#x60; buffer in &#x60;executeIntegrityCheck&#x60; &#x60;finally&#x60; block
  - Update constructor Javadoc to remove &#x60;UnsupportedOperationException&#x60;
- AbstractVaultStrategy :
  - Add &#x60;StringUtils.isBlank&#x60; and &#x60;Objects.isNull&#x60; guards in &#x60;validateName&#x60;, &#x60;validateDataSize&#x60;, &#x60;validateKey&#x60;, &#x60;validateSecret&#x60;, &#x60;decodeToChars&#x60;, &#x60;encodeToBuffer&#x60;, and &#x60;nativeFailure&#x60;
  - Update Javadoc &#x60;@throws&#x60; clauses for new validation checks and remove null-check note on &#x60;arena&#x60; parameter in &#x60;encodeToBuffer&#x60;
- LinuxKeyringStrategy :
  - Add &#x60;Objects.isNull&#x60; and &#x60;StringUtils.isBlank&#x60; guards in &#x60;throwIfError&#x60; and &#x60;cStringLength&#x60;
  - Document &#x60;IllegalArgumentException&#x60; in Javadoc for &#x60;throwIfError&#x60; and &#x60;cStringLength&#x60;
- MacKeychainStrategy :
  - Rename &#x60;SEC_ITEM_COPY_MATCHING1&#x60; constant to &#x60;SEC_ITEM_COPY_MATCHING_NAME&#x60; and make it private
  - Add &#x60;Objects.isNull&#x60; and &#x60;StringUtils.isBlank&#x60; guards in &#x60;constant&#x60;, &#x60;osStatusError&#x60;, &#x60;withKeychain&#x60;, &#x60;releaseQuietly&#x60;, &#x60;secItemAdd&#x60;, &#x60;secItemUpdate&#x60;, &#x60;secItemCopyMatching&#x60;, &#x60;secItemDelete&#x60;, &#x60;cfDataLength&#x60;, &#x60;cfDataBytePtr&#x60;, &#x60;cfRelease&#x60;, &#x60;identityQuery&#x60;, &#x60;track&#x60;, &#x60;requireCreated&#x60;, &#x60;createDictionary&#x60;, &#x60;releaseAll&#x60;, &#x60;createCFString&#x60;, and &#x60;createCFData&#x60;
  - Update Javadoc parameters and &#x60;@throws&#x60; clauses for guarded methods
- WindowsCredentialManagerStrategy :
  - Add &#x60;Objects.isNull&#x60; and &#x60;StringUtils.isBlank&#x60; guards in &#x60;NativeCredentialRecord.fromSegment&#x60;, &#x60;lastError&#x60;, &#x60;win32Error&#x60;, &#x60;read&#x60;, and &#x60;freeCredential&#x60;
  - Document parameters and &#x60;@throws&#x60; clauses in Javadoc for &#x60;read&#x60;, &#x60;NativeCredentialRecord.fromSegment&#x60;, &#x60;lastError&#x60;, &#x60;win32Error&#x60;, and &#x60;freeCredential&#x60;
- Tests pass

([750106bebb3f579](https://github.com/Lob2018/native-vault/commit/750106bebb3f57963f1ba6f2febe3f2f21b17579))

📚 docs README.md: Move platform visuals table after sample code
- README.md :
  - Move OS mapping and visual inspection table below sample usage code
  - Add introductory sentence referencing sample namespace, key, and secret
- Tests pass.

([c88903bda85959a](https://github.com/Lob2018/native-vault/commit/c88903bda85959a8d1e5e9487a1afad4d02f185d))

📚 docs  Linux.jpg, Windows.jpg, macOS.jpg, CHANGELOG.md, README.md: Add OS UI visuals and mapping table
- Linux.jpg :
  - Add Linux keyring UI screenshot
- Windows.jpg :
  - Add Windows Credential Manager UI screenshot
- macOS.jpg :
  - Add macOS Keychain Access UI screenshot
- CHANGELOG.md :
  - Record previous fix entry under Unreleased
- README.md :
  - Add UI app and Visual columns with OS screenshots to mapping table
- Tests pass.

([207c2ffe4a18b9b](https://github.com/Lob2018/native-vault/commit/207c2ffe4a18b9b64491cff443194b2caef3c007))

🐛 fix README.md, NativeVault.java, AbstractVaultStrategyBoundaryITest.java: Fix platform namespace mapping docs and key length limit
- README.md :
  - Update platform isolation notes and add OS namespace and key mapping table
- NativeVault.java :
  - Document Linux, macOS, and Windows namespace mapping in Javadocs
- AbstractVaultStrategyBoundaryITest.java :
  - Restrict namespace length deduction to Windows only
- Tests pass.

([af33a7c967729a2](https://github.com/Lob2018/native-vault/commit/af33a7c967729a26874b0423df398967d19d0bd0))

📚 docs Doxygen

([492732668ed0b8e](https://github.com/Lob2018/native-vault/commit/492732668ed0b8eaecc63bdb4113bd56ae1f1123))

🐛 fix CrossPlatformVaultLoader, AbstractVaultStrategy, LinuxKeyringStrategy, MacKeychainStrategy, WindowsCredentialManagerStrategy: Fix Linux namespace isolation and harden native calls
CrossPlatformVaultLoader:
  - Add a Linker.Option varargs parameter forwarded to downcallHandle (firstVariadicArg, captureCallState)
  - Throw a clear UnsatisfiedLinkError with the original cause when a native library cannot be opened
  - Add Javadoc
AbstractVaultStrategy:
  - Add validateName to reject null, empty and NUL-containing names, and call it from validateKey
  - Add allocateTerminated to append the NUL terminator (1 byte, or 2 for UTF-16) to native strings
  - Add isNullPointer, wipe and decodeToChars helpers (exact-size decoding, heap buffers wiped)
  - Wipe the temporary encoded buffer in allocateSegment and validateDataSize
  - Add nativeFailure to convert Throwable from method handles into NativeVaultException (Errors rethrown)
  - Replace the catch and rethrow in concatNamespaceAndKey with a finally that wipes the array on failure
  - Add Javadoc
LinuxKeyringStrategy:
  - Fix namespace isolation: keep the schema name intact and NUL-terminated instead of zero-filling it
  - Hold the schema in a GC-managed Arena.ofAuto instead of a shared arena
  - Fix the SecretSchema layout with the reserved int and its padding
  - Read gboolean as a 32-bit int
  - Declare store, lookup and clear as variadic with Linker.Option.firstVariadicArg (6, 3 and 3)
  - Pass a GError out parameter and throw NativeVaultException with the libsecret message instead of ignoring errors
  - Release returned passwords with secret_password_free instead of g_free
  - Use allocateTerminated for keys and secrets, and decode secrets into an exact-size array
  - Fail explicitly when a native secret is not NUL-terminated within bounds
  - Remove throws Throwable from private helpers
  - Add constants for the label, GError message offset and maximum message size
  - Add Javadoc
MacKeychainStrategy:
  - Change the item layout: the namespace is stored in kSecAttrService and the key in kSecAttrAccount, so items stored with the previous layout are no longer found
  - Pass the addresses of the kCFTypeDictionary key and value callbacks instead of values read from them
  - Report OSStatus errors, with errSecItemNotFound mapped to empty or false
  - Throw NativeVaultException when SecItemAdd or SecItemUpdate fails instead of returning false
  - Release every CoreFoundation object in a finally, attaching release failures as suppressed exceptions
  - Decode secrets directly from native memory into an exact-size array
  - Wrap each method handle call in a small helper and remove throws Throwable
  - Add constants ERR_SEC_DUPLICATE_ITEM and ERR_SEC_ITEM_NOT_FOUND
  - Add Javadoc
WindowsCredentialManagerStrategy:
  - Use allocateTerminated for the UTF-16 TargetName
  - Pass the secret segment directly as credential blob and remove the extra copy
  - Capture GetLastError with Linker.Option.captureCallState on CredWriteW, CredReadW and CredDeleteW
  - Treat ERROR_NOT_FOUND (1168) as empty or false and throw NativeVaultException with the Win32 code otherwise
  - Throw NativeVaultException when store fails instead of returning false
  - Decode secrets into an exact-size array and guard the maximum blob size
  - Wrap method handle calls and remove throws Throwable from private helpers
  - Add constants ERROR_NOT_FOUND and CAPTURE_LAYOUT
  - Add Javadoc
- Tests pass.

([319963dc1be711a](https://github.com/Lob2018/native-vault/commit/319963dc1be711a713835595ded7ac45648c722d))

🐛 fix CrossPlatformVaultLoader, WindowsCredentialManagerStrategy: Fix native library loading and enhance error handling
-CrossPlatformVaultLoader : Add support for resolving and loading the Kernel32 system library.
-WindowsCredentialManagerStrategy : Implement allocateWideString for proper UTF-16LE null-terminated native strings and integrate GetLastError diagnostics on CredWriteW failures.
-Tests pass.

([8169de38a69a5c4](https://github.com/Lob2018/native-vault/commit/8169de38a69a5c42d5e3c9df6f8658bfacab1a0a))

📚 docs Doxygen with updated UML class diagram

([14f5fd6f81aaa5a](https://github.com/Lob2018/native-vault/commit/14f5fd6f81aaa5a2b4c1741d5f612f8e37e1f3f9))

📚 docs Doxygen with updated UML class diagram

([5131358c596f338](https://github.com/Lob2018/native-vault/commit/5131358c596f338148eba5a0e2de545a7de2ae0c))

📚 docs Doxygen

([4805a36ac9188e8](https://github.com/Lob2018/native-vault/commit/4805a36ac9188e8e517a98ee2c9e025546c12530))

✨ feat NativeVault: enforce reserved key prefix protection with test bypass mechanism
-Add __nv_ reserved key prefix check across all public CRUD operations (&#x60;setSecret&#x60;, &#x60;getSecret&#x60;, &#x60;removeSecret&#x60;, &#x60;hasSecret&#x60;) to protect internal integrity mechanisms.
-Introduce package-private &#x60;setAllowReservedKeysForTest&#x60; method supported by a &#x60;volatile boolean&#x60; flag to safely enable reserved key usage in integration tests.
-Update &#x60;NativeVaultITest&#x60; with proper lifecycle hooks to toggle and clean up the bypass flag.
-Improve documentation and build instructions in README.md.
-Tests pass.

([82715b9e81c2cdf](https://github.com/Lob2018/native-vault/commit/82715b9e81c2cdfab6c14d52ff6669ce3fd967a6))

✅ test AbstractVaultStrategyBoundaryITest: Enhance exception validation by asserting precise error messages in boundary tests
-AbstractVaultStrategyBoundaryITest : Assert exact exception messages for key and secret size boundary violations.
-Tests pass.

([38687f383f2ffd8](https://github.com/Lob2018/native-vault/commit/38687f383f2ffd8c91738b800f08bc40a5493a51))

📚 docs Doxygen

([0882ff567d7ec20](https://github.com/Lob2018/native-vault/commit/0882ff567d7ec20c2505306f0e79a862cc3461c6))

♻️ refactor class.puml, LinuxKeyringStrategy, AbstractVaultStrategyBoundaryITest: Safely scan null-terminated strings, optimize cross-platform boundary tests, and update uml class diagram
-LinuxKeyringStrategy: Prevent out-of-bounds reading during password length calculation by checking boundedResult size.
-AbstractVaultStrategyBoundaryITest: Refactor platform identification constants, optimize max user key calculation for Linux, and share maxSecretSize initialization.
-class.puml: Update UML class diagram to reflect recent structural adjustments.
-Tests pass.

([4a016be5c419623](https://github.com/Lob2018/native-vault/commit/4a016be5c4196238c385df70ea7abadca9c65058))

♻️ refactor NativeVaultExceptionUTest: Specify unit test with UTests in the class name

([5820659f7444069](https://github.com/Lob2018/native-vault/commit/5820659f74440699ee29f4e49bc0377d83ee9995))

♻️ refactor AbstractVaultStrategy, NativeVaultITest, AbstractVaultStrategyBoundaryITest: Optimize platform-aware byte-size validation and add boundary integration tests
-AbstractVaultStrategy: Introduce IS_WINDOWS constant with Locale.ROOT and extract validateDataSize utility for secure and reusable buffer validation.
-Rename NativeVaultTest to NativeVaultITest to reflect integration test nature.
-AbstractVaultStrategyBoundaryITest: to validate platform-specific key and secret boundary size limits.
-Tests pass.

([53bdf3d037cac1c](https://github.com/Lob2018/native-vault/commit/53bdf3d037cac1c5befe56f08c2b45ebcb282b1b))

♻️ refactor AbstractVaultStrategy, MacKeychainStrategy, class.puml: Refactor strategy helper methods to static, optimize MacKeychain memory dictionaries, and enhance documentation
-AbstractVaultStrategy: Converted validation, zero-filling, segment allocation, and key concatenation helper methods to static.
-MacKeychainStrategy: Refactored CoreFoundation dictionary creation, string/data encoding, resource release, and arena validation helpers to static.
-Uml: Updated class diagram to reflect static modifiers across strategy helpers and utility methods.
-Tests pass.

([703c17c56f9c7b7](https://github.com/Lob2018/native-vault/commit/703c17c56f9c7b7f830bd179af6771dfb5b0cd9f))

📚 docs Doxygen

([b8680b2816b73fc](https://github.com/Lob2018/native-vault/commit/b8680b2816b73fca2e280058d8d3901902071f15))

✨ feat .sdkmanrc, TestVault.java, README.md: Add JBang support and native vault test script
-.sdkmanrc: Add jbang&#x3D;0.143.0.
-.myresources/scripts/TestVault: Create test script for validating NativeVault operations using JBang.
-README.md: Document the JBang quick-testing workflow.
-Tests pass.

([9b5bcbf96aca91b](https://github.com/Lob2018/native-vault/commit/9b5bcbf96aca91b4789174b15a51ae9673958c7f))

📚 docs Doxygen

([4bd62d1b17262b4](https://github.com/Lob2018/native-vault/commit/4bd62d1b17262b4b67d27c5aa86a10075a749d78))

♻️ refactor class.puml: Update MacKeychainStrategy class content
-class.puml: Add missing static method handles, CoreFoundation function descriptors, and global segment constants for macOS Keychain strategy.
-Tests pass.

([1576ea07d32f9c7](https://github.com/Lob2018/native-vault/commit/1576ea07d32f9c770f43e869f25bdbf1451a6b8e))

🐛 fix MacKeychainStrategy: Align CF_DICTIONARY_CREATE function descriptor with native signature
-Changes CF_DICTIONARY_CREATE FunctionDescriptor argument types to match the expected parameter sequence of ADDRESS, ADDRESS, ADDRESS, JAVA_LONG, ADDRESS, ADDRESS.
-Tests pass.

([cf361a45851745b](https://github.com/Lob2018/native-vault/commit/cf361a45851745bd418505e5ef13d34bdf1e646a))

🐛 fix MacKeychainStrategy: Fix SecItemAdd native method call signature
-MacKeychainStrategy: Update SEC_ITEM_ADD invocation to pass two arguments matching the native function descriptor.
-Tests pass.

([4ad87f59f01d21e](https://github.com/Lob2018/native-vault/commit/4ad87f59f01d21ee69a08f008863edba799b9989))

🐛 fix MacKeychainStrategy: Correct CFDictionaryCreate native method handle signature and add missing dictionary callbacks
-Update CF_DICTIONARY_CREATE function descriptor to match all 6 expected parameters (including key and value callback pointers).
-Resolve WrongMethodTypeException by correctly loading and passing kCFTypeDictionaryKeyCallBacks and kCFTypeDictionaryValueCallBacks.
-Tests pass.

([a45e7e351828c44](https://github.com/Lob2018/native-vault/commit/a45e7e351828c443de016424e663ef6e86956c43))

🐛 fix MacKeychainStrategy: Prevent IndexOutOfBoundsException on global native symbols by reinterpreting symbol segments before dereferencing
-Apply&#x60;.reinterpret(8) on symbol lookup segments for global keychain constants and CoreFoundation objects prior to fetching their address.
-Tests pass.

([dad7018b66b3d69](https://github.com/Lob2018/native-vault/commit/dad7018b66b3d697042688f138c3a1e3c3d4bfea))

🐛 fix MacKeychainStrategy: Fix native symbol resolution and prevent IndexOutOfBoundsException during static initialization
- MacKeychainStrategy:
 -Directly dereference Security and CoreFoundation symbol segments using get(ValueLayout.ADDRESS, 0) during static lookup.
 -Use raw memory segment references for global keychain constants and boolean values in FFM dictionary lookups.
- Tests pass.

([d57f02bca4a71c8](https://github.com/Lob2018/native-vault/commit/d57f02bca4a71c8c69e8d81b80d0ac6f7811592c))

🐛 fix MacKeychainStrategy: Resolve JVM crash (SIGABRT/Exit Code 134) on macOS by replacing raw string pointers with CoreFoundation dictionaries.
-MacKeychainStrategy:
 -Update native FFM bindings to correctly construct CFDictionary for SecItemAdd, SecItemCopyMatching, SecItemDelete, and SecItemUpdate.
 -Ensure explicit native resource release via CFRelease and prevent heap corruption.
-Tests pass.

([8e7067530bc432b](https://github.com/Lob2018/native-vault/commit/8e7067530bc432b91cbcae4085da8d3b69d24058))

📚 docs Doxygen

([c2c1a40350d64cc](https://github.com/Lob2018/native-vault/commit/c2c1a40350d64ccc0b05031e9bb6c7361edc7681))

✨ feat src/*, LICENSE.txt, pom.xml, README.md: Update license from GPLv3 to AGPLv3
- Update license headers and project metadata to AGPLv3.
- Tests pass.

([d9d14f66860ae3c](https://github.com/Lob2018/native-vault/commit/d9d14f66860ae3c039239256eadd1fa4a887cccd))

📚 docs pom.xml: Add SCM configuration
- Add connection, developerConnection, url, and tag elements to the pom.xml file.
- Tests pass.

([e4223253274486c](https://github.com/Lob2018/native-vault/commit/e4223253274486c4eeb88654f3c9540880bd25d8))

🐛 fix pom.xml, CHANGELOG: from CanScan to native-vault, and update Doxygen

([9c3342f4a0ad5e4](https://github.com/Lob2018/native-vault/commit/9c3342f4a0ad5e4ca2b77a57ccb5381eba4e3ef1))

📚 docs Doxygen

([fc07873a26d78d8](https://github.com/Lob2018/native-vault/commit/fc07873a26d78d8c5a2369949ababfd234272d6b))

✨ feat pom.xml, README.md, CHANGELOG.md: Add git-changelog-maven-plugin, CHANGELOG badge, and CHANGELOG
- README.md :
  - Add CHANGELOG shield badge.
  - Update Online Javadoc badge formatting.
- pom.xml :
  - Integrate se.bjurr.gitchangelog:git-changelog-maven-plugin v2.4.0 with custom Handlebars template and generate-resources execution phase.
- Tests pass.

([46504ddbd904c73](https://github.com/Lob2018/native-vault/commit/46504ddbd904c73ec196b5ea5750c04f57b40729))

♻️ refactor UML: Moved UML diagrams to .myresources/uml

([f86ef8fe03446cf](https://github.com/Lob2018/native-vault/commit/f86ef8fe03446cf348cd159255477577c92ffa07))

📚 docs Doxygen

([39796f6a8be4545](https://github.com/Lob2018/native-vault/commit/39796f6a8be4545e10d11b611afa7cd7f3cfea1a))

📚 docs README.md: Format architecture section heading level and adjust diagram list items

([e5e1801ac5e8c65](https://github.com/Lob2018/native-vault/commit/e5e1801ac5e8c65bacfdbbd4e8456093cf4f1506))

✨ feat pom.xml, README.md, class.puml, usecase.puml: Add UML architecture documentation and PlantUML build generation
- Add PlantUML maven execution configuration in pom.xml to generate SVG diagrams during build.
- Create class.puml and usecase.puml schemas under .myresources/uml.
- Update README.md to integrate the new Architecture (UML) section with raw image links.
- Tests pass.

([72831610d946c75](https://github.com/Lob2018/native-vault/commit/72831610d946c75aa0f72b0cbf75a99dab45ab6e))

📚 docs Doxygen

([c95d332662ee245](https://github.com/Lob2018/native-vault/commit/c95d332662ee2457e52c11d9b03afe5f4e1f7f4f))

📚 docs README.md: Update security warning to CAUTION block specifying key concatenation

([e289213015b7d56](https://github.com/Lob2018/native-vault/commit/e289213015b7d56536aacecf05308d1a01acb715))

📚 docs README.md: Update security warning to CAUTION block explaining namespace isolation mechanics

([0b081fda7aa78e5](https://github.com/Lob2018/native-vault/commit/0b081fda7aa78e590b305cc6ba671d7ccb31a184))

♻️ refactor NativeVault: remove String overload methods to enforce char[] usage for keys and secrets
- NativeVault:
    - Remove String parameter overloads for setSecret, getSecret, removeSecret, and hasSecret.
    - Remove unused Apache Commons Lang StringUtils import.
- NativeVaultTest:
    - Refactor test cases and teardown logic to use char[] buffers exclusively with proper zero-filling.
    - Remove string-based test methods and update test class javadoc.
- Tests pass.

([41a3c99f061597f](https://github.com/Lob2018/native-vault/commit/41a3c99f061597fbb8e0426ee5ac8c2bbd28e990))

✨ feat NativeVault: Support namespace isolation, enhanced memory hygiene, unified key and secret size validation
- LinuxKeyringStrategy:
    - Add schemaName parameter to constructor and initialize schemaSegment dynamically.
    - Refactor strategy methods to use validateKey, validateSecret, and zeroFill.
    - Implement secure null-terminated string length calculation for retrieve and exists.
- MacKeychainStrategy:
    - Add namespace parameter to constructor and clone array.
    - Implement namespaced key concatenation using concatNamespaceAndKey in store, retrieve, delete, and exists.
    - Refactor native pointer handling and release logic with zero-filling.
- WindowsCredentialManagerStrategy:
    - Add namespace parameter to constructor and clone array.
    - Integrate concatNamespaceAndKey for target names in store, retrieve, delete, and exists.
    - Apply centralized secret and key length validations.
- AbstractVaultStrategy:
    - Add MAX_KEY_BYTE_SIZE and platform-specific secret size constants.
    - Implement validateKey, validateSecret, and overloaded zeroFill methods.
    - Add concatNamespaceAndKey helper method with validation.
- NativeVault:
    - Update constructor to require a namespace character array.
    - Remove static initialization and replace with instance-level strategy and verification state.
    - Update getIntegrityTestKey method name.
- NativeVaultTest:
    - Pass namespace parameter to NativeVault instantiation in setUp.
    - Add unit tests for over-limit keys and secrets.
    - Update integrity check key method reference.
- README.md:
    - Update code examples to use the new namespace-aware NativeVault constructor.
    - Adjust buffer cleanup and variable scopes in documentation.
- Tests pass.

([bfbedc74f5be376](https://github.com/Lob2018/native-vault/commit/bfbedc74f5be376c5f8f88da509568e5ed1fc540))

♻️ refactor CrossPlatformVaultLoader: Refactor native symbol lookup resolution
- CrossPlatformVaultLoader:
     - Extract symbol lookup resolution logic into a private helper method.
     - Add Javadoc documentation for the new resolution helper.
     - Optimize symbol search flow and clean up imports.
- Tests pass.

([0bee8a74ecb1e1d](https://github.com/Lob2018/native-vault/commit/0bee8a74ecb1e1d048c60df9e9cc6039dded27d0))

♻️  refactor WindowsCredentialManagerStrategy: Refactor native Windows credential structure mapping
- NativeCredentialRecord:
     - Add private static record for mapping native CREDENTIAL structures.
     - Declare static VarHandles for layout fields.
     - Implement fromSegment mapping method.
- WindowsCredentialManagerStrategy:
     - Replace manual offset lookups with static VarHandles for store, retrieve, and delete logic.
     - Optimize retrieve method to decode UTF-16LE directly from MemorySegment via ByteBuffer.
     - Centralize resource cleanup and blob zero-filling in freeCredential method.
- Tests pass.

([cbae1c9c1d8c1b6](https://github.com/Lob2018/native-vault/commit/cbae1c9c1d8c1b672a4b0a1470d334f8a0d62b7d))

📝 style README.md: Run automatic code formatter

([7c39d704bd4815f](https://github.com/Lob2018/native-vault/commit/7c39d704bd4815fdb85cec31e3a5454b05980ed0))

📚 docs README: improve readability and naming in usage demo
- README.md: Format long character array declarations across multiple lines.
- README.md: Simplify action comments and rename lambda parameter to rawSecret.
- Tests pass.

([e61ce47a23f43af](https://github.com/Lob2018/native-vault/commit/e61ce47a23f43af71e1eaa94a895f77cb2e7bcd8))

📚 docs README: enhance memory hygiene safety in usage demo with try-finally block
- README: Wrap secret processing in try-finally block to guarantee zero-fill memory cleanup on retrieved character arrays.
- README: Import or use direct Arrays.fill calls cleanly.
- Tests pass.

([f37991cb2285ffe](https://github.com/Lob2018/native-vault/commit/f37991cb2285ffe4126ed622e60c4b36e268c3f7))

♻️ refactor CrossPlatformVaultLoader, AbstractVaultStrategy, WindowsCredentialManagerStrategy: standardize validation exceptions and memory segment allocation
- CrossPlatformVaultLoader: Replace NullPointerException with IllegalArgumentException for descriptor validation.
- AbstractVaultStrategy: Uniformize parameter checks using Objects.isNull and IllegalArgumentException.
- WindowsCredentialManagerStrategy: Remove redundant keySegment method and leverage inherited allocateSegment.
- Tests pass.

([765bae1fb1bc954](https://github.com/Lob2018/native-vault/commit/765bae1fb1bc9541187cd10da7bbaf0f2de69a42))

🐛 fix WindowsCredentialManagerStrategy: decode retrieved credential blob using UTF-16LE instead of UTF-8
- WindowsCredentialManagerStrategy : update retrieve() method to decode binary blob with UTF-16LE matching the storage encoding format
- Tests pass.

([896fa6d0586f19e](https://github.com/Lob2018/native-vault/commit/896fa6d0586f19e2800e4bcab8400c481a0bea91))

📚 docs Doxygen

([da004b66441bfa2](https://github.com/Lob2018/native-vault/commit/da004b66441bfa2f5c439450b6be81067df13bb9))

📚 docs VaultStrategy, NativeVault: Add JavaDoc

([ca4ec77f84b4e69](https://github.com/Lob2018/native-vault/commit/ca4ec77f84b4e6928ed69b3f89ddedd51c50c96f))

♻️ refactor NativeVault, AbstractVaultStrategy, LinuxKeyringStrategy, MacKeychainStrategy, VaultStrategy, WindowsCredentialManagerStrategy: architectural cleanup and windows credential encoding fix
- NativeVault : move OS detection logic into facade
- AbstractVaultStrategy : introduce abstract base class for shared memory helpers
- LinuxKeyringStrategy, MacKeychainStrategy, WindowsCredentialManagerStrategy : extend AbstractVaultStrategy and adjust class visibility
- VaultStrategy : convert interface to pure contract without default helper methods
- WindowsCredentialManagerStrategy : enforce UTF-16LE encoding and remove redundant buffer size allocation
- Tests pass.

([059d82952e7b254](https://github.com/Lob2018/native-vault/commit/059d82952e7b254f427b9753cad60f806bc9a34f))

📚 docs Doxygen

([9be9ffffc2ab6b8](https://github.com/Lob2018/native-vault/commit/9be9ffffc2ab6b8164352cb2ec7aac4e902abb00))

♻️ refactor VaultStrategy: Check NPE for charset in allocateSegment method
- Tests pass

([155d4d7af0fe9e3](https://github.com/Lob2018/native-vault/commit/155d4d7af0fe9e38592128a3d855963411be9cdb))

✨ feat NativeVault,NativeVaultException,LinuxKeyringStrategy,MacKeychainStrategy,VaultStrategy,WindowsCredentialManagerStrategy: Refactor native vault strategy interfaces to handle char arrays and enforce strict zero-fill memory sanitization
- NativeVault: Remove redundant segment allocation wrappers and delegate raw secret management directly to strategies.
- NativeVaultException: Add single-parameter constructor for string messages.
- LinuxKeyringStrategy: Refactor store, retrieve, and delete methods to utilize safer char array signatures with guaranteed off-heap buffer cleanup.
- MacKeychainStrategy: Implement robust memory sanitization and safe pointer reinterpretation across all OS keychain operations.
- VaultStrategy: Update interface contract from MemorySegment to char[] for secrets, and provide default security utilities.
- WindowsCredentialManagerStrategy: Secure native credential blobs and buffers with comprehensive finalization blocks.
- Tests pass.

([0a48af4d8b35ad3](https://github.com/Lob2018/native-vault/commit/0a48af4d8b35ad3e10f6e1e173efffb472b1faac))

✨ feat VaultStrategy, NativeVault, and strategies: migrate from MemorySegment to char arrays and remove AutoCloseable lifecycle
- README.md: update usage example to reflect removal of AutoCloseable and add initialization comment
- NativeVault: remove AutoCloseable interface, arena field, and close method, and add thread-safe synchronization for integrity check
- CrossPlatformVaultLoader: fix exception message formatting consistency
- LinuxKeyringStrategy: update store and retrieve signatures to use char arrays and confined arenas
- MacKeychainStrategy: update store and retrieve signatures to use char arrays and confined arenas
- VaultStrategy: adjust interface method signatures to eliminate arena parameter requirements
- WindowsCredentialManagerStrategy: update store and retrieve methods to handle char arrays and internal confined arenas
- NativeVaultTest: remove vault close calls in tearDown and add test for secret updates
- Tests pass.

([19e3cd9257f68cf](https://github.com/Lob2018/native-vault/commit/19e3cd9257f68cfccde21f1a239dd2234c4c2160))

🔧 chore .snyk: Add Snyk configuration file

([ee166d20d0ac7d2](https://github.com/Lob2018/native-vault/commit/ee166d20d0ac7d28a40d81acc5e4b7aede39013b))

📚 docs Doxygen

([0e8a9a0e1120a8f](https://github.com/Lob2018/native-vault/commit/0e8a9a0e1120a8fe90dcb14ec1339c7a196c80e9))

✨ feat NativeVault, LinuxKeyringStrategy, WindowsCredentialManagerStrategy, VaultStrategy, NativeVaultException, module-info, NativeVaultTest: Enhance exception handling, memory safety, and thread safety
- NativeVault:
	- Update javadoc and usage example to catch NativeVaultException and LinkageError.
	- Implement static initialization with AtomicReference and boolean verification for strategies.
	- Switch to Arena.ofShared() for thread safety and update method signatures to throw NativeVaultException.
- LinuxKeyringStrategy:
	- Add NativeVaultException to strategy method signatures and handle native failures gracefully.
	- Secure byte buffers and memory segments with proper zero-filling.
- WindowsCredentialManagerStrategy:
	- Add NativeVaultException to strategy method signatures and handle native errors.
	- Implement secure keySegment allocation and robust null pointer checks for native handles.
- VaultStrategy:
	- Propagate NativeVaultException across all interface method declarations.
- NativeVaultException:
	- Change superclass from RuntimeException to Exception.
- module-info:
	- Export fr.softsf.vault.exception package.
- NativeVaultTest:
	- Adapt setup, teardown, and unit tests to handle NativeVaultException.
- Tests pass.

([304a50af398308b](https://github.com/Lob2018/native-vault/commit/304a50af398308b5f282562cb465824e84469f9f))

📚 docs Doxygen

([5606cef3c50ef79](https://github.com/Lob2018/native-vault/commit/5606cef3c50ef79851768b37ba7886a779cd2b1f))

♻️ refactor NativeVault, CrossPlatformVaultLoader: harmonize null checks and update Javadocs
- NativeVault :
	- Replace Objects.isNull with Objects.requireNonNull for arena and segment validation
	- Update constructor and method Javadocs to document NullPointerException
- CrossPlatformVaultLoader :
	- Replace Objects.isNull with Objects.requireNonNull for descriptor validation
	- Update Javadoc to document NullPointerException and UnsatisfiedLinkError
- Tests pass.

([36e664ef06acc90](https://github.com/Lob2018/native-vault/commit/36e664ef06acc905f1b166da13378d8b35a34bd8))

📚 docs README.md: Update native vault project introduction with explicit library context

([63530043b664cde](https://github.com/Lob2018/native-vault/commit/63530043b664cde1dfc7bf2ef5ebc791ce41abc3))

📚 docs README.md: Add lock emoji to main title

([c089cf839ef2317](https://github.com/Lob2018/native-vault/commit/c089cf839ef23170ab047f93e5a3ecf3e5dd56dc))

🐛 fix README.md: Add empty line before session note to prevent markdown table rendering issues

([0d2897ae590a775](https://github.com/Lob2018/native-vault/commit/0d2897ae590a77560f66cb395296e66d274f12a3))

📚 docs README.md: Add active desktop session note with HTML tag for secure storage providers table

([986be4d7b44760d](https://github.com/Lob2018/native-vault/commit/986be4d7b44760d6b25a84fbc512a5b0f9078e72))

📚 docs NativeVault: Update Javadoc documentation and configuration files
- NativeVault.java:
	- Add Javadoc documentation for class and methods
- Doxyfile:
	- Update configuration to use README.md as mainpage and include it in inputs
- README.md:
	- Enhance with online Javadoc badge and updated usage example with secure char arrays
- mainpage.dox:
	- Remove obsolete mainpage.dox file
- Tests pass.

([28b956916bb4ec1](https://github.com/Lob2018/native-vault/commit/28b956916bb4ec132f6bdd15183309e3c933b5cc))

📚 docs README.md: Add clickable Online Javadoc heading

([fb7f1484c9256a4](https://github.com/Lob2018/native-vault/commit/fb7f1484c9256a4f5a3f19a24df831c1c328c036))

📚 docs Doxygen

([12d89df909d3f74](https://github.com/Lob2018/native-vault/commit/12d89df909d3f74132396017e6a1953a7d0fea86))

♻️ refactor: LinuxKeyringStrategy, VaultStrategy, WindowsCredentialManagerStrategy: Add explicit null and argument validation
-LinuxKeyringStrategy:
	-Add input parameter checks and NPE validation for key, secretData, and arena
-VaultStrategy:
	-Document expected exceptions in interface Javadoc
-WindowsCredentialManagerStrategy:
	-Add input parameter checks and NPE validation for key, secretData, and arena
-Tests pass.

([977ae3797308779](https://github.com/Lob2018/native-vault/commit/977ae37973087792872f51794302dc28df68d70c))

📚 docs LinuxKeyringStrategy, WindowsCredentialManagerStrategy: Add official API reference links to Javadocs
- Add Libsecret API Reference and GLib Reference Manual links to LinuxKeyringStrategy.
- Add Wincred.h Win32 API Reference link to WindowsCredentialManagerStrategy.
- Tests pass.

([da2271af5878aae](https://github.com/Lob2018/native-vault/commit/da2271af5878aaee541f6d166d4519d038c79473))

♻️ refactor README.md, NativeVault, LinuxKeyringStrategy, WindowsCredentialManagerStrategy: Improve native initialization safety and documentation
- README.md :
	- Update usage example with defensive try-catch error handling block
- NativeVault :
	- Add Javadoc note regarding static initialization and try-catch requirements
- LinuxKeyringStrategy :
	- Extract ATTRIBUTES constant and update layout path element reference
	- Wrap static initialization in defensive try-catch block preserving critical JVM errors
- WindowsCredentialManagerStrategy :
	- Wrap static initialization in defensive try-catch block preserving critical JVM errors
- Tests pass.

([a1dee5a1425a527](https://github.com/Lob2018/native-vault/commit/a1dee5a1425a527d5f24ef6389488ab135d60b61))

✨ feat .sdkmanrc, runConfigurations: Add SDKMAN configuration and platform-specific IDE run configurations
- .sdkmanrc :
	- Define Java 25 and Maven 3.9.16.
- .idea/runConfigurations/Verify (Linux).xml :
	- Create Linux verify run configuration with SDKMAN environment variables.
- .idea/runConfigurations/Verify (Windows).xml :
	- Rename existing verify configuration for Windows compatibility.
- .run/Spotbugs GUI (Linux).run.xml :
	- Create Linux Spotbugs GUI run configuration with SDKMAN environment variables.
- .run/Spotbugs GUI (Windows).run.xml :
	- Rename existing Spotbugs GUI configuration for Windows compatibility.
- Tests pass.

([65555f88ea3930f](https://github.com/Lob2018/native-vault/commit/65555f88ea3930f491b4353b59aab36db77550f0))

♻️ refactor LinuxKeyringStrategy: Refactor LinuxKeyringStrategy for SecretSchema memory layout and native bindings
- Define SECRET_SCHEMA_LAYOUT and SECRET_SCHEMA_ATTRIBUTE_LAYOUT constants.
- Add Javadoc to keySegment helper method.
- Update store, retrieve, delete, and exists to use schema segments.
- Tests pass.

([78708dd14285051](https://github.com/Lob2018/native-vault/commit/78708dd1428505149d1d7559704df90479d6ebf5))

🛠️ build: pom.xml, README.md: Update compiler release and documentation for Java 25 requirement
- Update maven.compiler.release property to 25 in pom.xml.
- Update JDK prerequisite to 25 in README.md.
- Tests pass.

([b8b5ea295b77b8f](https://github.com/Lob2018/native-vault/commit/b8b5ea295b77b8f50bd9020704eb510f41d70672))

✨ feat pom.xml: Add Spotless configuration
- Configure Spotless plugin for source code formatting
- Tests pass.

([89f924d78757571](https://github.com/Lob2018/native-vault/commit/89f924d78757571cdc302645665814821c7ad316))

📚 docs README.md: Document key collision risk and update usage example with unique package-prefixed key variable
- Document OS keychain collision risk with a warning callout in README.md.
- Refactor code snippet to use a dedicated unique package-prefixed key variable to avoid keychain collisions.
- Tests pass.

([db528db9e311324](https://github.com/Lob2018/native-vault/commit/db528db9e3113240eeae6b8ebc586a054204d26c))

📚 docs README: Add target environment constraints
- Document desktop application requirement and headless server incompatibility
- Tests pass.

([370e37fc44eb6df](https://github.com/Lob2018/native-vault/commit/370e37fc44eb6df32aed80d9a572f9abc3b1561a))

🔧 chore Verify.xml: Rename IntelliJ run configuration from Package to Verify and update goal to verify
- Update Maven goal from package to verify in run configuration
- Tests pass.

([5bac29d1084a292](https://github.com/Lob2018/native-vault/commit/5bac29d1084a292dcd354966a713badc466fd919))

📚 docs: README, NativeVault: Document upsert behavior for setSecret method
- NativeVault : Update Javadoc for string and char[] overloads
- README : Clarify upsert behavior in sample code
- Tests pass.

([599aa48b20053e0](https://github.com/Lob2018/native-vault/commit/599aa48b20053e0e85e2aad637d2c4842cd08d16))

🔧 chore pom.xml: Set version to 0.1.0
- Downgrade project version to 0.1.0 in pom.xml
- Tests pass.

([fb4ab4e443e346e](https://github.com/Lob2018/native-vault/commit/fb4ab4e443e346eb87304007d80ae3a9431ab79c))

📚 docs README.md: Mark project as in development
- Add status badge and warning callout to README.md
- Tests pass.

([1565959cabda2f9](https://github.com/Lob2018/native-vault/commit/1565959cabda2f95126dfe08f6a744614b1579e8))

🛠️ build _template__of_JUnit.xml, NOTICE.txt, README.md, pom.xml: Finalize documentation, NOTICE compliance and Java 22 release configuration
 - NOTICE.txt : MIT attribution for conceptual inspiration
 - README.md : update with unified structure and precise technical description
 - pom.xml : setting maven.compiler.release to 22
 - Tests pass.

([59589f89d09c888](https://github.com/Lob2018/native-vault/commit/59589f89d09c888520e500f4ca7b369972de2c87))

♻️ refactor NativeVault, NativeVaultTest: Centralize integrity test key and update test suite
- NativeVault: Define INTEGRITY_TEST_KEY constant and getIntegrityTestKeyChar helper method, and update IntegrityHolder to use them.
- NativeVaultTest: Refactor test cases to use the centralized integrity key and add memory sanitation with Arrays.fill.
- Tests pass.

([b1caaa1f819ae75](https://github.com/Lob2018/native-vault/commit/b1caaa1f819ae75db5cfa409a38650b53ed6e086))

✅ test NativeVaultTest: Update tests to assert boolean return values for String-based setSecret and removeSecret operations :
- Tests pass.

([5dfc84cfda84461](https://github.com/Lob2018/native-vault/commit/5dfc84cfda844613b26d9f74bd9582951c263354))

♻️ refactor NativeVault, LinuxKeyringStrategy, MacKeychainStrategy, WindowsCredentialManagerStrategy, VaultStrategy: Cleanup runConfigurations, migrate strategy package, remove logging for silent failure contract, and package-private strategy classes :
- Package.xml : Add Maven package run configuration.
- _template__of_JUnit.xml : Remove obsolete JUnit configuration template.
- NativeVault : Remove logger instance and calls, update methods to return boolean execution status, and remove redundant strategy null check in integrity validation.
- LinuxKeyringStrategy : Move to strategy package, make class package-private, add Glib g_free cleanup and error handling.
- MacKeychainStrategy : Move to strategy package, make class package-private, add CoreFoundation CFRelease cleanup and error handling.
- VaultStrategy : Move to strategy package, remove logger and logging statements.
- WindowsCredentialManagerStrategy : Move to strategy package, make class package-private, remove error logging.
- module-info : Remove redundant java.base requirement.
- Tests pass.

([f30d123f5f0783c](https://github.com/Lob2018/native-vault/commit/f30d123f5f0783c52be177c610cc847706bb725b))

✅ test NativeVaultExceptionTest: Add unit tests for exception handling
- NativeVaultExceptionTest:
    - Add unit tests verifying constructor arguments, detail message mapping, and cause propagation.
    - Implement assertions checking exception state.
- Tests pass.

([94f98c3d7358ebb](https://github.com/Lob2018/native-vault/commit/94f98c3d7358ebb5a008b9409579796365e6238b))

♻️ refactor NativeVault, WindowsCredentialManagerStrategy, pom, runConfigurations: Refactor native vault integrity check to lazy initialization and update build/test configurations
- Tests pass.

([b8577f4df85ffc5](https://github.com/Lob2018/native-vault/commit/b8577f4df85ffc535f19ab083e70fc6926a557f8))

♻️ refactor CrossPlatformVaultLoader: Streamline Advapi32 library lookup string concatenation
- CrossPlatformVaultLoader: Remove redundant lowercase evaluation and inline libraryFile variable
- Tests pass.

([67736690568b237](https://github.com/Lob2018/native-vault/commit/67736690568b237e3c9df12adfe37c6ee3bc41da))

✨ feat NativeVault, CrossPlatformVaultLoader, LinuxKeyringStrategy, MacKeychainStrategy, VaultStrategy, WindowsCredentialManagerStrategy, module-info, pom.xml, NativeVaultTest: Implement Windows-ready native vault library using Java 25 FFM API with other OS implementations remaining to be developed
- NativeVault: Implement security facade with char array buffer handling, arena lifecycle management, and static CRUD verification
- CrossPlatformVaultLoader: Configure native function symbol lookup and FFM linker downcall handling across platforms
- LinuxKeyringStrategy: Add libsecret implementation for Linux keyring operations with secure memory allocation [Status: Pending Development]
- MacKeychainStrategy: Add Security framework implementation for macOS keychain storage and retrieval [Status: Pending Development]
- VaultStrategy: Define polymorphic interface for OS-native credential management and platform detection logic
- WindowsCredentialManagerStrategy: Add Advapi32 implementation for Windows credential management with structure layout mapping [Status: Operational]
- module-info: Define module descriptor exporting vault packages and requiring java.base
- pom.xml: Configure Maven project for Java 25, native access argument, and JUnit 5 dependencies
- NativeVaultTest: Add unit tests following Given-When-Then convention for lifecycle and CRUD operations
- Tests pass.

([6a1aa085dd806b3](https://github.com/Lob2018/native-vault/commit/6a1aa085dd806b3bb2f3eb0d500fd28ebf6ca8d4))

♻️ refactor .gitignore: Update ignore patterns for project and IDE files

([ee76d5fb99822eb](https://github.com/Lob2018/native-vault/commit/ee76d5fb99822eb9cf5443ad622edbd6835ac7a2))

♻️ refactor .gitignore: Exclude target, .idea and out folders

([31a8e74a670363c](https://github.com/Lob2018/native-vault/commit/31a8e74a670363c1c2b273233b1178a2ce3ad3ff))

Initial commit

([621a6dd4a3cb2d0](https://github.com/Lob2018/native-vault/commit/621a6dd4a3cb2d01b487cc533186a8577911a24c))
