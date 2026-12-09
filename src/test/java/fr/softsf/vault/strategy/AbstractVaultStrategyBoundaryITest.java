/*
 * NativeVault - Copyright © 2026-present SOFT64.FR Lob2018
 * Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
 * See the full license at: https://github.com/Lob2018/native-vault/blob/main/LICENSE
 */
package fr.softsf.vault.strategy;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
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

    private NativeVault vault;
    private char[] maxKey;
    private long maxSecretSize;

    /** Sets up the test environment before each test execution. */
    @BeforeEach
    void setUp() throws NativeVaultException {
        char[] namespace = {
            'f', 'r', '.', 's', 'o', 'f', 't', 's', 'f', '.', 'm', 'y', 'a', 'p', 'p'
        };
        vault = new NativeVault(namespace);

        int maxKeyChars =
                IS_WINDOWS
                        ? AbstractVaultStrategy.MAX_KEY_BYTE_SIZE / 2
                        : AbstractVaultStrategy.MAX_KEY_BYTE_SIZE;
        int maxUserKeyLength = maxKeyChars - (IS_WINDOWS ? (namespace.length + 1) : 0);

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
                Arrays.fill(maxKey, '\0');
            }
        }
    }

    /** Tests boundary conditions for maximum exact valid key and secret sizes across platforms. */
    @Test
    void givenMaxExactValidKeyAndSecret_whenSetSecret_thenSuccess() throws NativeVaultException {
        char[] maxSecret = new char[(int) maxSecretSize];
        Arrays.fill(maxSecret, 's');

        try {
            vault.setSecret(maxKey, maxSecret);
            Optional<char[]> retrieved = vault.getSecret(maxKey);
            assertTrue(retrieved.isPresent());
            assertArrayEquals(maxSecret, retrieved.get());
            Arrays.fill(retrieved.get(), '\0');
        } finally {
            Arrays.fill(maxSecret, '\0');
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
            Arrays.fill(invalidKey, '\0');
            Arrays.fill(validSecret, '\0');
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
            Arrays.fill(normalKey, '\0');
            Arrays.fill(tooLargeSecret, '\0');
        }
    }

    /** Tests name validation for null, blank labels, and null, empty, or NUL-containing names. */
    @Test
    void givenInvalidNameOrLabel_whenValidateName_thenThrowIllegalArgumentException() {
        char[] validName = {'a', 'b'};
        char[] emptyName = new char[0];
        char[] nulName = {'a', '\0', 'b'};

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
                () -> AbstractVaultStrategy.validateName(nulName, "Key"));
    }

    /** Tests key validation for null, empty, and NUL-containing keys. */
    @Test
    void givenInvalidKey_whenValidateKey_thenThrowIllegalArgumentException() {
        char[] emptyKey = new char[0];
        char[] nulKey = {'k', '\0'};

        assertThrows(IllegalArgumentException.class, () -> AbstractVaultStrategy.validateKey(null));
        assertThrows(
                IllegalArgumentException.class, () -> AbstractVaultStrategy.validateKey(emptyKey));
        assertThrows(
                IllegalArgumentException.class, () -> AbstractVaultStrategy.validateKey(nulKey));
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
            assertEquals(0, segment.get(java.lang.foreign.ValueLayout.JAVA_BYTE, 0));
            assertEquals(0, segment.get(java.lang.foreign.ValueLayout.JAVA_BYTE, 7));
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
            AbstractVaultStrategy.zeroFill(decoded);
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
            assertEquals((byte) 'o', raw.get(java.lang.foreign.ValueLayout.JAVA_BYTE, 0));
            assertEquals((byte) 'k', raw.get(java.lang.foreign.ValueLayout.JAVA_BYTE, 1));

            MemorySegment utf8Terminated =
                    AbstractVaultStrategy.allocateTerminated(arena, data, StandardCharsets.UTF_8);
            assertEquals(3, utf8Terminated.byteSize());
            assertEquals(0, utf8Terminated.get(java.lang.foreign.ValueLayout.JAVA_BYTE, 2));

            MemorySegment utf16Terminated =
                    AbstractVaultStrategy.allocateTerminated(
                            arena, data, StandardCharsets.UTF_16LE);
            assertEquals(6, utf16Terminated.byteSize());
            assertEquals(0, utf16Terminated.get(java.lang.foreign.ValueLayout.JAVA_BYTE, 4));
            assertEquals(0, utf16Terminated.get(java.lang.foreign.ValueLayout.JAVA_BYTE, 5));
        }
    }

    /** Tests concatenation of namespace and key as well as failure on invalid combined length. */
    @Test
    void givenNamespaceAndKey_whenConcatNamespaceAndKey_thenCombineOrThrow() {
        char[] ns = {'a', 'p', 'p'};
        char[] key = {'t', 'o', 'k', 'e', 'n'};
        char[] combined = AbstractVaultStrategy.concatNamespaceAndKey(ns, key);
        try {
            assertArrayEquals("app.token".toCharArray(), combined);
        } finally {
            AbstractVaultStrategy.zeroFill(combined);
        }

        char[] hugePart = new char[AbstractVaultStrategy.MAX_KEY_BYTE_SIZE];
        Arrays.fill(hugePart, 'x');
        try {
            assertThrows(
                    IllegalArgumentException.class,
                    () -> AbstractVaultStrategy.concatNamespaceAndKey(hugePart, key));
        } finally {
            AbstractVaultStrategy.zeroFill(hugePart);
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
            Arrays.fill(validKey, '\0');
            Arrays.fill(tooLarge, '\0');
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
            Arrays.fill(valid, '\0');
        }
    }
}
