/*
 * NativeVault - Copyright © 2026-present SOFT64.FR Lob2018
 * Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
 * See the full license at: https://github.com/Lob2018/native-vault/blob/main/LICENSE
 */
package fr.softsf.vault.strategy;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Locale;
import java.util.Optional;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import fr.softsf.vault.NativeVault;
import fr.softsf.vault.exception.NativeVaultException;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Unit tests for strategy boundary conditions and package-private helpers. */
class AbstractVaultStrategyBoundaryITest {

    private static final String OS_NAME = System.getProperty("os.name").toLowerCase(Locale.ROOT);
    private static final boolean IS_WINDOWS = OS_NAME.contains("win");
    private static final boolean IS_MAC = OS_NAME.contains("mac");
    private static final char[] DEFAULT_NAMESPACE = {
        'f', 'r', '.', 's', 'o', 'f', 't', 's', 'f', '.', 'm', 'y', 'a', 'p', 'p'
    };

    private NativeVault vault;
    private char[] maxKey;
    private long maxSecretSize;

    /** Creates a fresh copy of the default test namespace. */
    private static char[] namespaceCopy() {
        return Arrays.copyOf(DEFAULT_NAMESPACE, DEFAULT_NAMESPACE.length);
    }

    /** Zero-fills all non-null character arrays passed in argument. */
    private static void wipe(char[]... arrays) {
        if (arrays == null) {
            return;
        }
        for (char[] array : arrays) {
            if (array != null) {
                Arrays.fill(array, '\0');
            }
        }
    }

    /** Creates a concrete strategy matching the current operating system. */
    private static AbstractVaultStrategy createPlatformStrategy() {
        char[] namespace = namespaceCopy();
        try {
            if (IS_WINDOWS) {
                return new WindowsCredentialManagerStrategy(namespace);
            }
            if (IS_MAC) {
                return new MacKeychainStrategy(namespace);
            }
            return new LinuxKeyringStrategy(namespace);
        } finally {
            wipe(namespace);
        }
    }

    /** Sets up the test environment before each test execution. */
    @BeforeEach
    void setUp() throws NativeVaultException {
        char[] namespace = namespaceCopy();
        try {
            vault = new NativeVault(namespace);
        } finally {
            wipe(namespace);
        }

        int maxKeyChars =
                IS_WINDOWS
                        ? AbstractVaultStrategy.MAX_KEY_BYTE_SIZE / 2
                        : AbstractVaultStrategy.MAX_KEY_BYTE_SIZE;
        int maxUserKeyLength = maxKeyChars - (IS_WINDOWS ? (DEFAULT_NAMESPACE.length + 1) : 0);

        maxKey = new char[maxUserKeyLength];
        Arrays.fill(maxKey, 'k');

        maxSecretSize =
                IS_WINDOWS
                        ? AbstractVaultStrategy.WINDOWS_CREDENTIAL_MANAGER_MAX_SECRET_BYTE_SIZE / 2
                        : IS_MAC
                                ? AbstractVaultStrategy.MACOS_KEYCHAIN_MAX_SECRET_BYTE_SIZE
                                : AbstractVaultStrategy.LINUX_SECRET_SERVICE_MAX_SECRET_BYTE_SIZE;

        try {
            vault.removeSecret(maxKey);
        } catch (Exception _) {
            // Ignored because the secret may not exist yet during initial setup
        }
    }

    /** Cleans up the test environment after each test execution. */
    @AfterEach
    void tearDown() throws NativeVaultException {
        if (vault != null && maxKey != null) {
            try {
                vault.removeSecret(maxKey);
            } finally {
                wipe(maxKey);
            }
        }
    }

    /** Tests boundary conditions for maximum exact valid key and secret sizes across platforms. */
    @Test
    void givenMaxExactValidKeyAndSecret_whenSetSecret_thenSuccess() throws NativeVaultException {
        char[] maxSecret = new char[(int) maxSecretSize];
        Arrays.fill(maxSecret, 's');
        char[] retrievedChars = null;

        try {
            vault.setSecret(maxKey, maxSecret);
            Optional<char[]> retrieved = vault.getSecret(maxKey);
            assertTrue(retrieved.isPresent());
            retrievedChars = retrieved.get();
            assertArrayEquals(maxSecret, retrievedChars);
        } finally {
            wipe(maxSecret, retrievedChars);
        }
    }

    /** Tests that exceeding the maximum valid key boundary throws NativeVaultException. */
    @Test
    void givenExceedingMaxKeySize_whenSetSecret_thenThrowException() {
        char[] invalidKey = new char[maxKey.length + 1];
        Arrays.fill(invalidKey, 'k');
        char[] validSecret = {'s'};

        try {
            NativeVaultException ex =
                    assertThrows(
                            NativeVaultException.class,
                            () -> vault.setSecret(invalidKey, validSecret));
            Throwable cause = ex.getCause();
            assertInstanceOf(IllegalArgumentException.class, cause);
            assertNotNull(cause.getMessage());
            assertTrue(cause.getMessage().contains("Key exceeds maximum allowed byte size"));
        } finally {
            wipe(invalidKey, validSecret);
        }
    }

    /** Tests that exceeding the platform maximum secret boundary throws NativeVaultException. */
    @Test
    void givenExceedingMaxSecretSize_whenSetSecret_thenThrowException() {
        char[] normalKey = {'k'};
        char[] tooLargeSecret = new char[(int) maxSecretSize + 1];
        Arrays.fill(tooLargeSecret, 's');

        try {
            NativeVaultException ex =
                    assertThrows(
                            NativeVaultException.class,
                            () -> vault.setSecret(normalKey, tooLargeSecret));
            Throwable cause = ex.getCause();
            assertInstanceOf(IllegalArgumentException.class, cause);
            assertNotNull(cause.getMessage());
            assertTrue(cause.getMessage().contains("Secret exceeds maximum allowed byte size"));
        } finally {
            wipe(normalKey, tooLargeSecret);
        }
    }

    /** Tests name validation for invalid labels or names, including single and middle NUL chars. */
    @Test
    void givenInvalidNameOrLabel_whenValidateName_thenThrowIllegalArgumentException() {
        char[] validName = {'a', 'b'};
        char[] emptyName = new char[0];
        char[] singleNulName = {'\0'};
        char[] middleNulName = {'a', '\0', 'b'};

        try {
            assertThrows(
                    IllegalArgumentException.class,
                    () -> AbstractVaultStrategy.validateName(validName, null));
            assertThrows(
                    IllegalArgumentException.class,
                    () -> AbstractVaultStrategy.validateName(validName, "   "));
            assertThrows(
                    IllegalArgumentException.class,
                    () -> AbstractVaultStrategy.validateName(null, "Key"));
            assertThrows(
                    IllegalArgumentException.class,
                    () -> AbstractVaultStrategy.validateName(emptyName, "Key"));
            assertThrows(
                    IllegalArgumentException.class,
                    () -> AbstractVaultStrategy.validateName(singleNulName, "Namespace"));
            assertThrows(
                    IllegalArgumentException.class,
                    () -> AbstractVaultStrategy.validateName(middleNulName, "Key"));
        } finally {
            wipe(validName, middleNulName);
        }
    }

    /** Tests key validation for null, empty, and single or middle NUL-containing keys. */
    @Test
    void givenInvalidKey_whenValidateKey_thenThrowIllegalArgumentException() {
        char[] emptyKey = new char[0];
        char[] singleNulKey = {'\0'};
        char[] middleNulKey = {'k', 'e', '\0', 'y'};

        try {
            assertThrows(
                    IllegalArgumentException.class, () -> AbstractVaultStrategy.validateKey(null));
            assertThrows(
                    IllegalArgumentException.class,
                    () -> AbstractVaultStrategy.validateKey(emptyKey));
            assertThrows(
                    IllegalArgumentException.class,
                    () -> AbstractVaultStrategy.validateKey(singleNulKey));
            assertThrows(
                    IllegalArgumentException.class,
                    () -> AbstractVaultStrategy.validateKey(middleNulKey));
        } finally {
            wipe(middleNulKey);
        }
    }

    /** Tests secret validation when a single or middle NUL character is passed. */
    @Test
    void givenNulSecret_whenValidateSecret_thenThrowIllegalArgumentException() {
        AbstractVaultStrategy strategy = createPlatformStrategy();
        char[] singleNulSecret = {'\0'};
        char[] middleNulSecret = {'s', 'e', '\0', 'c'};

        try {
            assertThrows(
                    IllegalArgumentException.class, () -> strategy.validateSecret(singleNulSecret));
            assertThrows(
                    IllegalArgumentException.class, () -> strategy.validateSecret(middleNulSecret));
        } finally {
            wipe(middleNulSecret);
        }
    }

    /** Tests null pointer detection for null, NULL, zero-address, and non-null segments. */
    @Test
    void givenMemorySegments_whenIsNullPointer_thenReturnExpectedResult() {
        assertTrue(AbstractVaultStrategy.isNullPointer(null));
        assertTrue(AbstractVaultStrategy.isNullPointer(MemorySegment.NULL));
        assertTrue(AbstractVaultStrategy.isNullPointer(MemorySegment.ofAddress(0L)));

        try (Arena arena = Arena.ofConfined()) {
            MemorySegment allocated = arena.allocate(8);
            assertFalse(AbstractVaultStrategy.isNullPointer(allocated));
        }
    }

    /** Tests zero-filling of memory segments, character arrays, and heap buffers. */
    @Test
    void givenBuffersAndArrays_whenZeroFillOrWipe_thenClearContents() {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment segment = arena.allocate(8);
            segment.fill((byte) 0x5A);
            AbstractVaultStrategy.zeroFill(segment);
            assertEquals(0, segment.get(ValueLayout.JAVA_BYTE, 0));
            assertEquals(0, segment.get(ValueLayout.JAVA_BYTE, 7));
        }

        char[] chars = {'s', 'e', 'c', 'r', 'e', 't'};
        AbstractVaultStrategy.zeroFill(chars);
        assertArrayEquals(new char[6], chars);

        ByteBuffer byteBuffer = ByteBuffer.wrap(new byte[] {1, 2, 3, 4});
        AbstractVaultStrategy.wipe(byteBuffer);
        assertArrayEquals(new byte[4], byteBuffer.array());

        CharBuffer charBuffer = CharBuffer.wrap(new char[] {'a', 'b', 'c'});
        AbstractVaultStrategy.wipe(charBuffer);
        assertArrayEquals(new char[3], charBuffer.array());
    }

    /** Tests decoding bytes to a char array and rejecting null arguments. */
    @Test
    void givenValidOrNullInput_whenDecodeToChars_thenDecodeOrThrow() {
        ByteBuffer encoded = StandardCharsets.UTF_8.encode("vault-token");
        char[] decoded = AbstractVaultStrategy.decodeToChars(encoded, StandardCharsets.UTF_8);
        try {
            assertArrayEquals("vault-token".toCharArray(), decoded);
        } finally {
            wipe(decoded);
        }

        assertThrows(
                IllegalArgumentException.class,
                () -> AbstractVaultStrategy.decodeToChars(null, StandardCharsets.UTF_8));
        encoded.rewind();
        assertThrows(
                IllegalArgumentException.class,
                () -> AbstractVaultStrategy.decodeToChars(encoded, null));
    }

    /** Tests segment allocation and NUL-terminated segment allocation for UTF-8 and UTF-16LE. */
    @Test
    void givenArenaAndData_whenAllocateSegmentOrTerminated_thenPopulateExpectedBytes() {
        char[] data = {'o', 'k'};

        try (Arena arena = Arena.ofConfined()) {
            MemorySegment raw =
                    AbstractVaultStrategy.allocateSegment(arena, data, StandardCharsets.UTF_8);
            assertEquals(2, raw.byteSize());
            assertEquals((byte) 'o', raw.get(ValueLayout.JAVA_BYTE, 0));
            assertEquals((byte) 'k', raw.get(ValueLayout.JAVA_BYTE, 1));

            MemorySegment utf8Terminated =
                    AbstractVaultStrategy.allocateTerminated(arena, data, StandardCharsets.UTF_8);
            assertEquals(3, utf8Terminated.byteSize());
            assertEquals(0, utf8Terminated.get(ValueLayout.JAVA_BYTE, 2));

            MemorySegment utf16Terminated =
                    AbstractVaultStrategy.allocateTerminated(
                            arena, data, StandardCharsets.UTF_16LE);
            assertEquals(6, utf16Terminated.byteSize());
            assertEquals(0, utf16Terminated.get(ValueLayout.JAVA_BYTE, 4));
            assertEquals(0, utf16Terminated.get(ValueLayout.JAVA_BYTE, 5));
        } finally {
            wipe(data);
        }
    }

    /** Tests concatenation of namespace and key as well as failure on invalid combined length. */
    @Test
    void givenNamespaceAndKey_whenConcatNamespaceAndKey_thenCombineOrThrow() {
        char[] ns = {'a', 'p', 'p'};
        char[] key = {'t', 'o', 'k', 'e', 'n'};
        char[] combined = AbstractVaultStrategy.concatNamespaceAndKey(ns, key);
        char[] hugePart = new char[AbstractVaultStrategy.MAX_KEY_BYTE_SIZE];
        Arrays.fill(hugePart, 'x');

        try {
            assertArrayEquals("app.token".toCharArray(), combined);
            assertThrows(
                    IllegalArgumentException.class,
                    () -> AbstractVaultStrategy.concatNamespaceAndKey(hugePart, key));
        } finally {
            wipe(ns, key, combined, hugePart);
        }
    }

    /** Tests conversion of throwables into NativeVaultException while rethrowing Errors. */
    @Test
    void givenThrowable_whenNativeFailure_thenWrapOrRethrowError() {
        NativeVaultException existing = new NativeVaultException("already wrapped");
        assertEquals(existing, AbstractVaultStrategy.nativeFailure("msg", existing));

        RuntimeException cause = new RuntimeException("boom");
        NativeVaultException wrapped = AbstractVaultStrategy.nativeFailure("failed", cause);
        assertEquals("failed", wrapped.getMessage());
        assertEquals(cause, wrapped.getCause());

        AssertionError error = new AssertionError("fatal");
        assertNotEquals(null, error);
        assertThrows(
                AssertionError.class,
                () -> {
                    throw AbstractVaultStrategy.nativeFailure("ignored", error);
                });
        assertThrows(
                IllegalArgumentException.class,
                () -> {
                    throw AbstractVaultStrategy.nativeFailure(" ", cause);
                });
        assertThrows(
                IllegalArgumentException.class,
                () -> {
                    throw AbstractVaultStrategy.nativeFailure("msg", null);
                });
    }

    /** Tests strategy secret validation for oversized secrets via vault operations. */
    @Test
    void givenOversizedSecret_whenSetSecret_thenThrowNativeVaultException() {
        char[] validKey = {'k', 'e', 'y'};
        char[] tooLarge = new char[(int) maxSecretSize + 1];
        Arrays.fill(tooLarge, 'x');

        try {
            NativeVaultException ex =
                    assertThrows(
                            NativeVaultException.class, () -> vault.setSecret(validKey, tooLarge));
            assertInstanceOf(IllegalArgumentException.class, ex.getCause());
        } finally {
            wipe(validKey, tooLarge);
        }
    }

    /** Tests allocation helpers when null or empty arguments are passed to encodeChecked. */
    @Test
    void givenInvalidArgs_whenAllocateSegment_thenThrowIllegalArgumentException() {
        char[] valid = {'a'};

        try (Arena arena = Arena.ofConfined()) {
            assertThrows(
                    IllegalArgumentException.class,
                    () ->
                            AbstractVaultStrategy.allocateSegment(
                                    null, valid, StandardCharsets.UTF_8));
            assertThrows(
                    IllegalArgumentException.class,
                    () ->
                            AbstractVaultStrategy.allocateSegment(
                                    arena, null, StandardCharsets.UTF_8));
            assertThrows(
                    IllegalArgumentException.class,
                    () ->
                            AbstractVaultStrategy.allocateSegment(
                                    arena, new char[0], StandardCharsets.UTF_8));
            assertThrows(
                    IllegalArgumentException.class,
                    () -> AbstractVaultStrategy.allocateSegment(arena, valid, null));
        } finally {
            wipe(valid);
        }
    }
}
