/*
 * NativeVault - Copyright © 2026-present SOFT64.FR Lob2018
 * Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
 * See the full license at: https://github.com/Lob2018/native-vault/blob/main/LICENSE
 */
package fr.softsf.vault.strategy;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import java.nio.charset.StandardCharsets;
import java.util.Objects;
import java.util.Optional;

import org.apache.commons.lang3.StringUtils;

import fr.softsf.vault.exception.NativeVaultException;
import fr.softsf.vault.internal.CrossPlatformVaultLoader;

/**
 * Linux Keyring implementation of the VaultStrategy interface utilizing the FFM API with GError
 * reporting, variadic-aware downcalls, libsecret secure memory release and heap memory hygiene.
 *
 * <p>The namespace is the libsecret schema name: it is configuration, not a secret, and must stay
 * valid in native memory for the lifetime of the strategy. It is held in a GC-managed arena, so no
 * explicit release is needed.
 *
 * @see <a href="https://gnome.pages.gitlab.gnome.org/libsecret/index.html">Libsecret API
 *     Reference</a>
 * @see <a href="https://docs.gtk.org/glib/">GLib Reference Manual</a>
 */
public final class LinuxKeyringStrategy extends AbstractVaultStrategy {
    private static final String LIB_NAME = "libsecret-1.so.0";
    private static final String GLIB_LIB_NAME = "libglib-2.0.so.0";
    private static final int MAX_LABEL_CHARS = 255;
    private static final long GERROR_MESSAGE_OFFSET = 8L;
    private static final long GERROR_MESSAGE_MAX_BYTES = 4096L;
    private static final String KEY = "key";

    private static final MemoryLayout SECRET_SCHEMA_ATTRIBUTE_LAYOUT =
            MemoryLayout.structLayout(
                    ValueLayout.ADDRESS.withName("name"),
                    ValueLayout.JAVA_INT.withName("type"),
                    MemoryLayout.paddingLayout(4));
    private static final String ATTRIBUTES = "attributes";
    private static final MemoryLayout SECRET_SCHEMA_LAYOUT =
            MemoryLayout.structLayout(
                    ValueLayout.ADDRESS.withName("name"),
                    ValueLayout.JAVA_INT.withName("flags"),
                    MemoryLayout.paddingLayout(4),
                    MemoryLayout.sequenceLayout(32, SECRET_SCHEMA_ATTRIBUTE_LAYOUT)
                            .withName(ATTRIBUTES),
                    ValueLayout.JAVA_INT.withName("reserved"),
                    MemoryLayout.paddingLayout(4),
                    MemoryLayout.sequenceLayout(7, ValueLayout.ADDRESS).withName("reserved1_7"));

    private static final MethodHandle STORE_HANDLE;
    private static final MethodHandle LOOKUP_HANDLE;
    private static final MethodHandle CLEAR_HANDLE;
    private static final MethodHandle SECRET_FREE_HANDLE;
    private static final MethodHandle G_ERROR_FREE_HANDLE;

    static {
        try {
            // gboolean is a 32-bit int. The three libsecret *_sync functions are variadic:
            // the attribute list starts at argument 6 (store) or 3 (lookup, clear).
            // Arity: store = 9 args, lookup = 6 args, clear = 6 args (schema, cancellable, error,
            // attribute name, attribute value, NULL terminator for the last two).
            STORE_HANDLE =
                    CrossPlatformVaultLoader.loadNativeFunction(
                            LIB_NAME,
                            "secret_password_store_sync",
                            FunctionDescriptor.of(
                                    ValueLayout.JAVA_INT,
                                    ValueLayout.ADDRESS,
                                    ValueLayout.ADDRESS,
                                    ValueLayout.ADDRESS,
                                    ValueLayout.ADDRESS,
                                    ValueLayout.ADDRESS,
                                    ValueLayout.ADDRESS,
                                    ValueLayout.ADDRESS,
                                    ValueLayout.ADDRESS,
                                    ValueLayout.ADDRESS),
                            Linker.Option.firstVariadicArg(6));
            LOOKUP_HANDLE =
                    CrossPlatformVaultLoader.loadNativeFunction(
                            LIB_NAME,
                            "secret_password_lookup_sync",
                            FunctionDescriptor.of(
                                    ValueLayout.ADDRESS,
                                    ValueLayout.ADDRESS,
                                    ValueLayout.ADDRESS,
                                    ValueLayout.ADDRESS,
                                    ValueLayout.ADDRESS,
                                    ValueLayout.ADDRESS,
                                    ValueLayout.ADDRESS),
                            Linker.Option.firstVariadicArg(3));
            CLEAR_HANDLE =
                    CrossPlatformVaultLoader.loadNativeFunction(
                            LIB_NAME,
                            "secret_password_clear_sync",
                            FunctionDescriptor.of(
                                    ValueLayout.JAVA_INT,
                                    ValueLayout.ADDRESS,
                                    ValueLayout.ADDRESS,
                                    ValueLayout.ADDRESS,
                                    ValueLayout.ADDRESS,
                                    ValueLayout.ADDRESS,
                                    ValueLayout.ADDRESS),
                            Linker.Option.firstVariadicArg(3));
            // Passwords returned by libsecret live in secure memory: they MUST be released with
            // secret_password_free (which wipes them), never with g_free.
            SECRET_FREE_HANDLE =
                    CrossPlatformVaultLoader.loadNativeFunction(
                            LIB_NAME,
                            "secret_password_free",
                            FunctionDescriptor.ofVoid(ValueLayout.ADDRESS));
            G_ERROR_FREE_HANDLE =
                    CrossPlatformVaultLoader.loadNativeFunction(
                            GLIB_LIB_NAME,
                            "g_error_free",
                            FunctionDescriptor.ofVoid(ValueLayout.ADDRESS));
        } catch (Throwable t) { // NOSONAR
            if (t instanceof Error error) {
                throw error;
            }
            throw new ExceptionInInitializerError(t);
        }
    }

    private final MemorySegment schemaSegment;
    private final String label;

    /**
     * Initializes a new instance of the {@code LinuxKeyringStrategy} with a custom namespace.
     *
     * @param schemaName the isolated schema name character array used for the Linux keyring
     * @throws IllegalArgumentException if {@code schemaName} is null, empty or contains NUL
     */
    public LinuxKeyringStrategy(char[] schemaName) {
        validateName(schemaName, "Schema");
        // GC-managed arena: the name, attribute name and schema segments share its scope, which
        // stays reachable through schemaSegment (and is kept alive during every native call).
        this.label = buildLabel(schemaName);
        Arena arena = Arena.ofAuto();
        // The schema keeps a POINTER to this name: it must stay intact (never zero-filled).
        MemorySegment nameSegment = allocateTerminated(arena, schemaName, StandardCharsets.UTF_8);
        MemorySegment attrNameSegment = arena.allocateFrom(KEY, StandardCharsets.UTF_8);
        MemorySegment segment = arena.allocate(SECRET_SCHEMA_LAYOUT);
        segment.set(
                ValueLayout.ADDRESS,
                SECRET_SCHEMA_LAYOUT.byteOffset(MemoryLayout.PathElement.groupElement("name")),
                nameSegment);
        segment.set(
                ValueLayout.JAVA_INT,
                SECRET_SCHEMA_LAYOUT.byteOffset(MemoryLayout.PathElement.groupElement("flags")),
                0);
        long attr0Offset =
                SECRET_SCHEMA_LAYOUT.byteOffset(
                        MemoryLayout.PathElement.groupElement(ATTRIBUTES),
                        MemoryLayout.PathElement.sequenceElement(0));
        segment.set(ValueLayout.ADDRESS, attr0Offset, attrNameSegment);
        segment.set(ValueLayout.JAVA_INT, attr0Offset + ValueLayout.ADDRESS.byteSize(), 0);
        long attr1Offset =
                SECRET_SCHEMA_LAYOUT.byteOffset(
                        MemoryLayout.PathElement.groupElement(ATTRIBUTES),
                        MemoryLayout.PathElement.sequenceElement(1));
        segment.set(ValueLayout.ADDRESS, attr1Offset, MemorySegment.NULL);
        segment.set(ValueLayout.JAVA_INT, attr1Offset + ValueLayout.ADDRESS.byteSize(), 0);
        this.schemaSegment = segment;
    }

    /**
     * Builds a length-bounded display label from {@code schemaName} for libsecret items without
     * exposing secret keys.
     *
     * @param schemaName the schema name character array
     * @return the sanitized display label, or {@code "NativeVault"} if no printable characters
     *     remain
     * @throws IllegalArgumentException if {@code schemaName} is null, empty, or contains a NUL
     *     character
     */
    private static String buildLabel(char[] schemaName) {
        validateName(schemaName, "Schema");
        int limit = Math.min(schemaName.length, MAX_LABEL_CHARS);
        StringBuilder builder = new StringBuilder(limit);
        for (int i = 0; i < limit; i++) {
            char c = schemaName[i];
            if (!Character.isISOControl(c)) {
                builder.append(c);
            }
        }
        if (builder.isEmpty()) {
            builder.append("NativeVault");
        }
        return builder.toString();
    }

    /**
     * Throws a {@link NativeVaultException} carrying the GLib message when libsecret filled the
     * {@code GError} out parameter, and frees that {@code GError}. Does nothing when no error was
     * reported.
     *
     * <p>The {@code GError} is freed even if its message cannot be read.
     *
     * @param errorPtr the {@code GError**} out parameter passed to the libsecret call
     * @param operation the message prefix used in the exception
     * @throws IllegalArgumentException if {@code errorPtr} is null or {@code operation} is blank
     * @throws NativeVaultException if libsecret reported an error, or if freeing the error fails
     */
    private static void throwIfError(MemorySegment errorPtr, String operation)
            throws NativeVaultException {
        if (Objects.isNull(errorPtr)) {
            throw new IllegalArgumentException("ErrorPtr cannot be null");
        }
        if (StringUtils.isBlank(operation)) {
            throw new IllegalArgumentException("Operation must not be blank");
        }
        MemorySegment gError = errorPtr.get(ValueLayout.ADDRESS, 0);
        if (isNullPointer(gError)) {
            return;
        }
        String detail = "unknown error";
        try {
            MemorySegment message =
                    gError.reinterpret(GERROR_MESSAGE_OFFSET + ValueLayout.ADDRESS.byteSize())
                            .get(ValueLayout.ADDRESS, GERROR_MESSAGE_OFFSET);
            if (!isNullPointer(message)) {
                detail = message.reinterpret(GERROR_MESSAGE_MAX_BYTES).getString(0);
            }
        } finally {
            freeGError(gError);
        }
        throw new NativeVaultException(operation + ": " + detail, null);
    }

    /**
     * Frees a GLib {@code GError} with {@code g_error_free}.
     *
     * <p>The error must not be used after this call. It is freed by the caller of the failed
     * libsecret function, which owns it.
     *
     * @param gError the pointer to the {@code GError} to free, possibly null
     * @throws NativeVaultException if the native call fails
     */
    private static void freeGError(MemorySegment gError) throws NativeVaultException {
        if (isNullPointer(gError)) {
            return;
        }
        try {
            G_ERROR_FREE_HANDLE.invokeExact(gError);
        } catch (Throwable t) { // NOSONAR
            throw nativeFailure("g_error_free failed", t);
        }
    }

    /**
     * Looks up a password in the Secret Service with {@code secret_password_lookup_sync}, using the
     * strategy's schema and the {@code key} attribute.
     *
     * <p>The returned pointer (if any) lives in libsecret secure memory: the caller must release it
     * with {@code secret_password_free}, which also wipes it. Never use {@code g_free} on it.
     *
     * @param arena the arena used for the temporary native arguments
     * @param keySeg the NUL-terminated key, used as the value of the {@code key} attribute
     * @param operation the message used if the call fails or libsecret reports an error
     * @return the password pointer, or {@link MemorySegment#NULL} when no item matches
     * @throws IllegalArgumentException if {@code arena} or {@code keySeg} is null, or {@code
     *     operation} is blank
     * @throws NativeVaultException if the native call fails or libsecret reports an error (locked
     *     keyring, no D-Bus session, etc.)
     */
    private MemorySegment lookup(Arena arena, MemorySegment keySeg, String operation)
            throws NativeVaultException {
        if (Objects.isNull(arena)) {
            throw new IllegalArgumentException("Arena cannot be null");
        }
        if (isNullPointer(keySeg)) {
            throw new IllegalArgumentException("KeySeg cannot be null");
        }
        if (StringUtils.isBlank(operation)) {
            throw new IllegalArgumentException("Operation must not be blank");
        }
        MemorySegment attrKeySeg = arena.allocateFrom(KEY, StandardCharsets.UTF_8);
        MemorySegment errorPtr = arena.allocate(ValueLayout.ADDRESS);
        MemorySegment result;
        try {
            result =
                    (MemorySegment)
                            LOOKUP_HANDLE.invokeExact(
                                    schemaSegment,
                                    MemorySegment.NULL,
                                    errorPtr,
                                    attrKeySeg,
                                    keySeg,
                                    MemorySegment.NULL);
        } catch (Throwable t) { // NOSONAR
            throw nativeFailure(operation, t);
        }
        throwIfError(errorPtr, operation);
        return isNullPointer(result) ? MemorySegment.NULL : result;
    }

    /**
     * Returns the length in bytes of a NUL-terminated native string, without the terminator.
     *
     * <p>The scan is bounded by the maximum secret size, so a pointer to an unterminated or
     * corrupted buffer cannot make it read arbitrary memory.
     *
     * @param pointer the pointer to the native string
     * @return the number of bytes before the NUL terminator
     * @throws IllegalArgumentException if {@code pointer} is null or a null native pointer
     * @throws IllegalStateException if no terminator is found within the maximum secret size
     */
    private static long cStringLength(MemorySegment pointer) {
        if (isNullPointer(pointer)) {
            throw new IllegalArgumentException("Pointer cannot be null");
        }
        MemorySegment bounded = pointer.reinterpret(LINUX_SECRET_SERVICE_MAX_SECRET_BYTE_SIZE + 1);
        long length = 0;
        while (length < bounded.byteSize() && bounded.get(ValueLayout.JAVA_BYTE, length) != 0) {
            length++;
        }
        if (length == bounded.byteSize()) {
            throw new IllegalStateException("Native secret is not NUL-terminated within bounds");
        }
        return length;
    }

    /**
     * Releases a secret pointer allocated in libsecret secure memory.
     *
     * @param result the secret pointer to free, possibly null
     * @throws NativeVaultException if {@code secret_password_free} fails
     */
    private static void freeSecret(MemorySegment result) throws NativeVaultException {
        if (isNullPointer(result)) {
            return;
        }
        try {
            SECRET_FREE_HANDLE.invokeExact(result);
        } catch (Throwable t) { // NOSONAR
            throw nativeFailure("secret_password_free failed", t);
        }
    }

    /**
     * Releases a secret pointer while preserving an existing failure as primary.
     *
     * @param result the secret pointer to free, possibly null
     * @param primary the exception already thrown, or {@code null} if none occurred
     * @throws NativeVaultException if no primary exception exists and release fails
     */
    private static void freeSecretQuietly(MemorySegment result, Throwable primary)
            throws NativeVaultException {
        try {
            freeSecret(result);
        } catch (NativeVaultException releaseFailure) {
            if (Objects.nonNull(primary)) {
                primary.addSuppressed(releaseFailure);
                return;
            }
            throw releaseFailure;
        }
    }

    @Override
    public boolean store(char[] key, char[] secret) throws NativeVaultException {
        validateKey(key);
        validateSecret(secret);
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment keySeg = null;
            MemorySegment secretSeg = null;
            try {
                keySeg = allocateTerminated(arena, key, StandardCharsets.UTF_8);
                secretSeg = allocateTerminated(arena, secret, StandardCharsets.UTF_8);
                MemorySegment attrKeySeg = arena.allocateFrom(KEY, StandardCharsets.UTF_8);
                MemorySegment labelSeg = arena.allocateFrom(label, StandardCharsets.UTF_8);
                MemorySegment errorPtr = arena.allocate(ValueLayout.ADDRESS);
                int stored =
                        (int)
                                STORE_HANDLE.invokeExact(
                                        schemaSegment,
                                        MemorySegment.NULL,
                                        labelSeg,
                                        secretSeg,
                                        MemorySegment.NULL,
                                        errorPtr,
                                        attrKeySeg,
                                        keySeg,
                                        MemorySegment.NULL);
                throwIfError(errorPtr, "Linux Keyring refused to store the secret");
                return stored != 0;
            } finally {
                zeroFill(secretSeg);
                zeroFill(keySeg);
            }
        } catch (NativeVaultException e) {
            throw e;
        } catch (Throwable t) {
            if (t instanceof Error error) {
                throw error;
            }
            throw new NativeVaultException("Failed to store secret in Linux Keyring", t);
        }
    }

    @Override
    public Optional<char[]> retrieve(char[] key) throws NativeVaultException {
        validateKey(key);
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment keySeg = null;
            MemorySegment result = MemorySegment.NULL;
            Throwable failure = null;
            try {
                keySeg = allocateTerminated(arena, key, StandardCharsets.UTF_8);
                result = lookup(arena, keySeg, "Linux Keyring lookup failed");
                if (isNullPointer(result)) {
                    return Optional.empty();
                }
                long length = cStringLength(result);
                return Optional.of(
                        decodeToChars(
                                result.reinterpret(length).asByteBuffer(), StandardCharsets.UTF_8));
            } catch (NativeVaultException | RuntimeException | Error e) { // NOSONAR
                failure = e;
                throw e;
            } catch (Throwable t) { // NOSONAR
                failure = t;
                throw new NativeVaultException("Failed to retrieve secret from Linux Keyring", t);
            } finally {
                try {
                    freeSecretQuietly(result, failure);
                } finally {
                    zeroFill(keySeg);
                }
            }
        }
    }

    @Override
    public boolean delete(char[] key) throws NativeVaultException {
        validateKey(key);
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment keySeg = null;
            try {
                keySeg = allocateTerminated(arena, key, StandardCharsets.UTF_8);
                MemorySegment attrKeySeg = arena.allocateFrom(KEY, StandardCharsets.UTF_8);
                MemorySegment errorPtr = arena.allocate(ValueLayout.ADDRESS);
                int removed =
                        (int)
                                CLEAR_HANDLE.invokeExact(
                                        schemaSegment,
                                        MemorySegment.NULL,
                                        errorPtr,
                                        attrKeySeg,
                                        keySeg,
                                        MemorySegment.NULL);
                throwIfError(errorPtr, "Linux Keyring refused to delete the secret");
                return removed != 0;
            } finally {
                zeroFill(keySeg);
            }
        } catch (NativeVaultException e) {
            throw e;
        } catch (Throwable t) {
            if (t instanceof Error error) {
                throw error;
            }
            throw new NativeVaultException("Failed to delete secret from Linux Keyring", t);
        }
    }

    /**
     * {@inheritDoc}
     *
     * <p>Note: libsecret's lookup decrypts the secret to answer, so it briefly transits through
     * libsecret secure memory (wiped by {@code secret_password_free}).
     */
    @Override
    public boolean exists(char[] key) throws NativeVaultException {
        validateKey(key);
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment keySeg = null;
            MemorySegment result = MemorySegment.NULL;
            Throwable failure = null;
            try {
                keySeg = allocateTerminated(arena, key, StandardCharsets.UTF_8);
                result = lookup(arena, keySeg, "Linux Keyring lookup failed");
                return !isNullPointer(result);
            } catch (NativeVaultException | RuntimeException | Error e) { // NOSONAR
                failure = e;
                throw e;
            } catch (Throwable t) { // NOSONAR
                failure = t;
                throw new NativeVaultException(
                        "Failed to check secret existence in Linux Keyring", t);
            } finally {
                try {
                    freeSecretQuietly(result, failure);
                } finally {
                    zeroFill(keySeg);
                }
            }
        }
    }
}
