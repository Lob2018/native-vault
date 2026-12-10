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
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Locale;
import java.util.Objects;

import org.apache.commons.lang3.StringUtils;

import fr.softsf.vault.exception.NativeVaultException;

public abstract sealed class AbstractVaultStrategy implements VaultStrategy
        permits MacKeychainStrategy, LinuxKeyringStrategy, WindowsCredentialManagerStrategy {

    /** Cached platform check to avoid redundant system property lookups and string allocations. */
    private static final boolean IS_WINDOWS =
            System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("win");

    /** Maximum allowed size in bytes for the identifier key across all platform strategies. */
    static final int MAX_KEY_BYTE_SIZE = 256;

    /** Maximum allowed size in bytes for the macOS Keychain Services secret payload. */
    static final long MACOS_KEYCHAIN_MAX_SECRET_BYTE_SIZE = 1024L * 64L;

    /** Maximum allowed size in bytes for the Linux Secret Service DBus backend secret payload. */
    static final long LINUX_SECRET_SERVICE_MAX_SECRET_BYTE_SIZE = 1024L * 64L;

    /** Maximum allowed size in bytes imposed by the Win32 Credential Manager CredWrite API. */
    static final int WINDOWS_CREDENTIAL_MANAGER_MAX_SECRET_BYTE_SIZE = 2560;

    /**
     * Validates a name (namespace, schema name or key): not null, not empty, no NUL character. NUL
     * characters would silently truncate C strings handed to native APIs.
     *
     * @param name the name to validate
     * @param label the label used in exception messages
     * @throws IllegalArgumentException if {@code label} is null or blank, or if {@code name} is
     *     null, empty, or contains a NUL character
     */
    static void validateName(char[] name, String label) {
        if (Objects.isNull(label)) {
            throw new IllegalArgumentException("Label cannot be null");
        }
        if (StringUtils.isBlank(label)) {
            throw new IllegalArgumentException("Label must not be blank");
        }
        if (Objects.isNull(name)) {
            throw new IllegalArgumentException(label + " name cannot be null");
        }
        if (name.length == 0) {
            throw new IllegalArgumentException(label + " name cannot be empty");
        }
        rejectNulChar(name, label + " name cannot contain NUL characters");
    }

    /**
     * Validates the secret constraints based on the specific platform strategy implementation.
     *
     * @param secret the secret to validate
     * @throws IllegalArgumentException if the secret is null, empty, contains a NUL character, or
     *     exceeds platform limits
     */
    final void validateSecret(char[] secret) {
        if (Objects.isNull(secret)) {
            throw new IllegalArgumentException("Secret cannot be null");
        }
        if (secret.length == 0) {
            throw new IllegalArgumentException("Secret cannot be empty");
        }
        rejectNulChar(secret, "Secret cannot contain NUL characters");
        long limit =
                switch (this) {
                    case WindowsCredentialManagerStrategy _ ->
                            WINDOWS_CREDENTIAL_MANAGER_MAX_SECRET_BYTE_SIZE;
                    case MacKeychainStrategy _ -> MACOS_KEYCHAIN_MAX_SECRET_BYTE_SIZE;
                    case LinuxKeyringStrategy _ -> LINUX_SECRET_SERVICE_MAX_SECRET_BYTE_SIZE;
                };
        validateDataSize(secret, limit, "Secret");
    }

    /**
     * Checks that a character array contains no NUL ({@code '\0'}) character.
     *
     * @param chars the character array to inspect
     * @param message the exception message when a NUL character is found
     * @throws IllegalArgumentException if {@code chars} contains {@code '\0'}
     */
    private static void rejectNulChar(char[] chars, String message) {
        for (char c : chars) {
            if (c == '\0') {
                throw new IllegalArgumentException(message);
            }
        }
    }

    /**
     * Validates data array size constraints against a specified byte limit.
     *
     * @param data the character array to validate
     * @param limit the maximum allowed byte size
     * @param errorMessage the exception message prefix if the limit is exceeded
     * @throws IllegalArgumentException if {@code errorMessage} is blank, {@code limit} is not
     *     positive, {@code data} is null or empty, or its encoded size exceeds {@code limit}
     */
    private static void validateDataSize(char[] data, long limit, String errorMessage) {
        if (StringUtils.isBlank(errorMessage)) {
            throw new IllegalArgumentException("ErrorMessage must not be blank");
        }
        if (limit <= 0) {
            throw new IllegalArgumentException("Limit must be positive");
        }
        if (Objects.isNull(data)) {
            throw new IllegalArgumentException(errorMessage + " data cannot be null");
        }
        if (data.length == 0) {
            throw new IllegalArgumentException(errorMessage + " data cannot be empty");
        }
        Charset charset = IS_WINDOWS ? StandardCharsets.UTF_16LE : StandardCharsets.UTF_8;
        ByteBuffer byteBuffer = charset.encode(CharBuffer.wrap(data));
        try {
            if (byteBuffer.remaining() > limit) {
                throw new IllegalArgumentException(
                        errorMessage + " exceeds maximum allowed byte size of " + limit);
            }
        } finally {
            wipe(byteBuffer);
        }
    }

    /**
     * Validates the key constraints.
     *
     * @param key the key to validate
     * @throws IllegalArgumentException if the key is null, empty, contains NUL or exceeds limits
     */
    static void validateKey(char[] key) {
        if (Objects.isNull(key)) {
            throw new IllegalArgumentException("Key cannot be null");
        }
        if (key.length == 0) {
            throw new IllegalArgumentException("Key cannot be empty");
        }
        validateName(key, "Key");
        validateDataSize(key, MAX_KEY_BYTE_SIZE, "Key");
    }

    /**
     * Tells whether a native pointer is null.
     *
     * @param segment the segment to test
     * @return true if the segment is null, {@link MemorySegment#NULL} or has a zero address
     */
    static boolean isNullPointer(MemorySegment segment) {
        return segment == null || segment.equals(MemorySegment.NULL) || segment.address() == 0;
    }

    /**
     * Overwrites the specified memory segment with zeros to ensure security.
     *
     * @param segment the memory segment to clear
     */
    static void zeroFill(MemorySegment segment) {
        if (!isNullPointer(segment)) {
            segment.fill((byte) 0);
        }
    }

    /**
     * Overwrites the specified character array with zeros to ensure security.
     *
     * @param array the character array to clear
     */
    static void zeroFill(char[] array) {
        if (array != null) {
            Arrays.fill(array, '\0');
        }
    }

    /**
     * Overwrites the whole backing array of a heap byte buffer with zeros.
     *
     * @param buffer the buffer to clear (ignored if null or not heap-backed)
     */
    static void wipe(ByteBuffer buffer) {
        if (buffer != null && buffer.hasArray()) {
            Arrays.fill(buffer.array(), (byte) 0);
        }
    }

    /**
     * Overwrites the whole backing array of a heap char buffer with zeros.
     *
     * @param buffer the buffer to clear (ignored if null or not heap-backed)
     */
    static void wipe(CharBuffer buffer) {
        if (buffer != null && buffer.hasArray()) {
            Arrays.fill(buffer.array(), '\0');
        }
    }

    /**
     * Decodes bytes into an exactly-sized character array and wipes the intermediate heap buffer.
     *
     * @param bytes the encoded bytes
     * @param charset the charset to decode with
     * @return a new array holding exactly the decoded characters (caller must zero-fill it)
     * @throws IllegalArgumentException if {@code bytes} or {@code charset} is null
     */
    static char[] decodeToChars(ByteBuffer bytes, Charset charset) {
        if (Objects.isNull(bytes)) {
            throw new IllegalArgumentException("Bytes buffer cannot be null");
        }
        if (Objects.isNull(charset)) {
            throw new IllegalArgumentException("Charset cannot be null");
        }
        CharBuffer decoded = charset.decode(bytes);
        try {
            char[] chars = new char[decoded.remaining()];
            decoded.get(chars);
            return chars;
        } finally {
            wipe(decoded);
        }
    }

    /**
     * Validates the arguments shared by the allocation helpers, then encodes the characters.
     *
     * <p>Memory hygiene: the returned buffer is a heap copy of the data. The caller is responsible
     * for wiping it with {@link #wipe(ByteBuffer)} once it has been copied to native memory.
     *
     * @param arena the memory arena the caller will allocate from
     * @param data the character array to encode
     * @param charset the charset to use for encoding
     * @return a new heap buffer holding the encoded bytes, ready to be read
     * @throws IllegalArgumentException if {@code arena} or {@code charset} is null, or if {@code
     *     data} is null or empty
     */
    private static ByteBuffer encodeChecked(Arena arena, char[] data, Charset charset) {
        if (Objects.isNull(arena)) {
            throw new IllegalArgumentException("Arena cannot be null");
        }
        if (Objects.isNull(data)) {
            throw new IllegalArgumentException("Data cannot be null");
        }
        if (data.length == 0) {
            throw new IllegalArgumentException("Data cannot be empty");
        }
        if (Objects.isNull(charset)) {
            throw new IllegalArgumentException("Charset cannot be null");
        }
        return charset.encode(CharBuffer.wrap(data));
    }

    /**
     * Allocates and populates a memory segment for the given character data. The segment holds
     * exactly the encoded bytes (no terminator).
     *
     * @param arena the memory arena
     * @param data the character array data
     * @param charset the charset to use for encoding
     * @return the allocated memory segment
     * @throws IllegalArgumentException if {@code arena}, {@code data}, or {@code charset} is null,
     *     or if {@code data} is empty
     */
    static MemorySegment allocateSegment(Arena arena, char[] data, Charset charset) {
        ByteBuffer byteBuffer = encodeChecked(arena, data, charset);
        try {
            MemorySegment segment = arena.allocate(byteBuffer.remaining());
            segment.copyFrom(MemorySegment.ofBuffer(byteBuffer));
            return segment;
        } finally {
            wipe(byteBuffer);
        }
    }

    /**
     * Allocates a segment holding the encoded data followed by a NUL terminator (one zero byte, or
     * two for UTF-16), as required by native C / wide-C string parameters.
     *
     * @param arena the memory arena
     * @param data the character array data
     * @param charset the charset to use for encoding
     * @return the allocated, terminated memory segment
     * @throws IllegalArgumentException if {@code arena}, {@code data}, or {@code charset} is null,
     *     or if {@code data} is empty
     */
    static MemorySegment allocateTerminated(Arena arena, char[] data, Charset charset) {
        ByteBuffer byteBuffer = encodeChecked(arena, data, charset);
        try {
            int length = byteBuffer.remaining();
            int terminator = StandardCharsets.UTF_16LE.equals(charset) ? 2 : 1;
            MemorySegment segment = arena.allocate(length + (long) terminator);
            segment.asSlice(0, length).copyFrom(MemorySegment.ofBuffer(byteBuffer));
            return segment;
        } finally {
            wipe(byteBuffer);
        }
    }

    /**
     * Concatenates the namespace and the user key with an intermediate dot separator and validates
     * all parts. Memory safety & hygiene: Caller is responsible for zero-filling the returned
     * array.
     *
     * @param namespace the namespace character array
     * @param key the user key character array
     * @return a new combined namespaced key array
     * @throws IllegalArgumentException if namespace, key, or the resulting combined key violates
     *     validation rules (null, empty, or exceeds maximum allowed length)
     */
    static char[] concatNamespaceAndKey(char[] namespace, char[] key) {
        validateKey(namespace);
        validateKey(key);
        char[] result = new char[namespace.length + 1 + key.length];
        boolean valid = false;
        try {
            System.arraycopy(namespace, 0, result, 0, namespace.length);
            result[namespace.length] = '.';
            System.arraycopy(key, 0, result, namespace.length + 1, key.length);
            validateKey(result);
            valid = true;
            return result;
        } finally {
            if (!valid) {
                zeroFill(result);
            }
        }
    }

    /**
     * Converts a {@link Throwable} raised by a native method handle invocation (which is declared
     * to throw {@code Throwable}) into a {@link NativeVaultException}. {@link Error}s are rethrown
     * untouched.
     *
     * @param message the message used when wrapping
     * @param t the caught throwable
     * @return the exception to throw
     * @throws IllegalArgumentException if {@code message} is blank or {@code t} is null
     */
    static NativeVaultException nativeFailure(String message, Throwable t) {
        if (StringUtils.isBlank(message)) {
            throw new IllegalArgumentException("Message must not be blank");
        }
        if (Objects.isNull(t)) {
            throw new IllegalArgumentException("Throwable cannot be null");
        }
        if (t instanceof Error error) {
            throw error;
        }
        if (t instanceof NativeVaultException nativeVaultException) {
            return nativeVaultException;
        }
        return new NativeVaultException(message, t);
    }
}
