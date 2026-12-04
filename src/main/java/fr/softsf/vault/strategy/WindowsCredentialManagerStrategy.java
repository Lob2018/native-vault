/*
 * NativeVault - Copyright © 2026-present SOFT64.FR Lob2018
 * Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
 * See the full license at: https://github.com/Lob2018/native-vault/blob/main/LICENSE
 */
package fr.softsf.vault.strategy;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.GroupLayout;
import java.lang.foreign.Linker;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.StructLayout;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.VarHandle;
import java.nio.charset.StandardCharsets;
import java.util.Objects;
import java.util.Optional;

import org.apache.commons.lang3.StringUtils;

import fr.softsf.vault.exception.NativeVaultException;
import fr.softsf.vault.internal.CrossPlatformVaultLoader;

/**
 * Windows Credential Manager implementation of the VaultStrategy interface utilizing the FFM API
 * with NUL-terminated wide strings, {@code GetLastError} reporting and heap memory hygiene.
 *
 * <p>The credential TargetName is {@code namespace + "." + key}.
 *
 * @see <a href="https://learn.microsoft.com/en-us/windows/win32/api/wincred/">Wincred.h Win32 API
 *     Reference</a>
 */
public final class WindowsCredentialManagerStrategy extends AbstractVaultStrategy {
    private static final String LIB_NAME = "Advapi32";
    private static final int CRED_TYPE_GENERIC = 1;
    private static final int CRED_PERSIST_LOCAL_MACHINE = 2;
    private static final int ERROR_NOT_FOUND = 1168;
    private static final String CREDENTIAL_BLOB_SIZE = "CredentialBlobSize";
    private static final String CREDENTIAL_BLOB = "CredentialBlob";
    private static final GroupLayout CREDENTIAL_LAYOUT =
            MemoryLayout.structLayout(
                    ValueLayout.JAVA_INT.withName("Flags"),
                    ValueLayout.JAVA_INT.withName("Type"),
                    ValueLayout.ADDRESS.withName("TargetName"),
                    ValueLayout.ADDRESS.withName("Comment"),
                    MemoryLayout.sequenceLayout(8, ValueLayout.JAVA_BYTE).withName("LastWritten"),
                    ValueLayout.JAVA_INT.withName(CREDENTIAL_BLOB_SIZE),
                    MemoryLayout.paddingLayout(4),
                    ValueLayout.ADDRESS.withName(CREDENTIAL_BLOB),
                    ValueLayout.JAVA_INT.withName("Persist"),
                    ValueLayout.JAVA_INT.withName("AttributeCount"),
                    ValueLayout.ADDRESS.withName("Attributes"),
                    ValueLayout.ADDRESS.withName("TargetAlias"),
                    ValueLayout.ADDRESS.withName("UserName"));

    /** Layout of the call state captured by the linker (holds the GetLastError value). */
    private static final StructLayout CAPTURE_LAYOUT = Linker.Option.captureStateLayout();

    public static final String GET_LAST_ERROR = "GetLastError";
    private static final long LAST_ERROR_OFFSET =
            CAPTURE_LAYOUT.byteOffset(MemoryLayout.PathElement.groupElement(GET_LAST_ERROR));

    /** Represents a mapped view of the native Windows CREDENTIAL structure. */
    private record NativeCredentialRecord(
            int flags,
            int type,
            MemorySegment targetName,
            int credentialBlobSize,
            MemorySegment credentialBlob,
            int persist) {

        private static final VarHandle FLAGS_HANDLE =
                CREDENTIAL_LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("Flags"));
        private static final VarHandle TYPE_HANDLE =
                CREDENTIAL_LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("Type"));
        private static final VarHandle TARGET_NAME_HANDLE =
                CREDENTIAL_LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("TargetName"));
        private static final VarHandle COMMENT_HANDLE =
                CREDENTIAL_LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("Comment"));
        private static final VarHandle BLOB_SIZE_HANDLE =
                CREDENTIAL_LAYOUT.varHandle(
                        MemoryLayout.PathElement.groupElement(CREDENTIAL_BLOB_SIZE));
        private static final VarHandle BLOB_HANDLE =
                CREDENTIAL_LAYOUT.varHandle(MemoryLayout.PathElement.groupElement(CREDENTIAL_BLOB));
        private static final VarHandle PERSIST_HANDLE =
                CREDENTIAL_LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("Persist"));
        private static final VarHandle ATTRIBUTE_COUNT_HANDLE =
                CREDENTIAL_LAYOUT.varHandle(
                        MemoryLayout.PathElement.groupElement("AttributeCount"));
        private static final VarHandle ATTRIBUTES_HANDLE =
                CREDENTIAL_LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("Attributes"));
        private static final VarHandle TARGET_ALIAS_HANDLE =
                CREDENTIAL_LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("TargetAlias"));
        private static final VarHandle USER_NAME_HANDLE =
                CREDENTIAL_LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("UserName"));

        /**
         * Maps a native memory segment to a NativeCredentialRecord instance.
         *
         * @param segment the memory segment representing the native struct
         * @return the mapped record
         * @throws IllegalArgumentException if {@code segment} is null
         */
        public static NativeCredentialRecord fromSegment(MemorySegment segment) {
            if (Objects.isNull(segment)) {
                throw new IllegalArgumentException("Segment cannot be null");
            }
            return new NativeCredentialRecord(
                    (int) FLAGS_HANDLE.get(segment, 0L),
                    (int) TYPE_HANDLE.get(segment, 0L),
                    (MemorySegment) TARGET_NAME_HANDLE.get(segment, 0L),
                    (int) BLOB_SIZE_HANDLE.get(segment, 0L),
                    (MemorySegment) BLOB_HANDLE.get(segment, 0L),
                    (int) PERSIST_HANDLE.get(segment, 0L));
        }
    }

    private static final MethodHandle WRITE_HANDLE;
    private static final MethodHandle READ_HANDLE;
    private static final MethodHandle DELETE_HANDLE;
    private static final MethodHandle CRED_FREE_HANDLE;
    private final char[] namespace;

    static {
        try {
            // The three Cred* calls capture GetLastError: their handles take the capture segment
            // as a leading parameter.
            WRITE_HANDLE =
                    CrossPlatformVaultLoader.loadNativeFunction(
                            LIB_NAME,
                            "CredWriteW",
                            FunctionDescriptor.of(
                                    ValueLayout.JAVA_INT,
                                    ValueLayout.ADDRESS,
                                    ValueLayout.JAVA_INT),
                            Linker.Option.captureCallState(GET_LAST_ERROR));
            READ_HANDLE =
                    CrossPlatformVaultLoader.loadNativeFunction(
                            LIB_NAME,
                            "CredReadW",
                            FunctionDescriptor.of(
                                    ValueLayout.JAVA_INT,
                                    ValueLayout.ADDRESS,
                                    ValueLayout.JAVA_INT,
                                    ValueLayout.JAVA_INT,
                                    ValueLayout.ADDRESS),
                            Linker.Option.captureCallState(GET_LAST_ERROR));
            DELETE_HANDLE =
                    CrossPlatformVaultLoader.loadNativeFunction(
                            LIB_NAME,
                            "CredDeleteW",
                            FunctionDescriptor.of(
                                    ValueLayout.JAVA_INT,
                                    ValueLayout.ADDRESS,
                                    ValueLayout.JAVA_INT,
                                    ValueLayout.JAVA_INT),
                            Linker.Option.captureCallState(GET_LAST_ERROR));
            CRED_FREE_HANDLE =
                    CrossPlatformVaultLoader.loadNativeFunction(
                            LIB_NAME, "CredFree", FunctionDescriptor.ofVoid(ValueLayout.ADDRESS));
        } catch (Throwable t) { // NOSONAR
            if (t instanceof Error error) {
                throw error;
            }
            throw new ExceptionInInitializerError(t);
        }
    }

    /**
     * Initializes a new instance of the {@code WindowsCredentialManagerStrategy} with a custom
     * namespace.
     *
     * @param namespace the isolated namespace character array used as a TargetName prefix for
     *     Windows credentials
     * @throws IllegalArgumentException if {@code namespace} is null, empty, contains NUL or is too
     *     long
     */
    public WindowsCredentialManagerStrategy(char[] namespace) {
        validateKey(namespace);
        this.namespace = namespace.clone();
    }

    /**
     * Reads the Win32 error code captured by the linker right after a native call.
     *
     * <p>The value must be read from the capture segment passed to that very call: calling {@code
     * GetLastError} later could return a value overwritten in the meantime by the JVM.
     *
     * @param capture the call-state segment filled by the call ({@code CAPTURE_LAYOUT})
     * @return the {@code GetLastError} value at the time of the call
     * @throws IllegalArgumentException if {@code capture} is null
     */
    private static int lastError(MemorySegment capture) {
        if (Objects.isNull(capture)) {
            throw new IllegalArgumentException("Capture cannot be null");
        }
        return capture.get(ValueLayout.JAVA_INT, LAST_ERROR_OFFSET);
    }

    /**
     * Builds the exception reporting a failed Credential Manager call.
     *
     * @param function the name of the native function that failed
     * @param code the Win32 error code reported by {@code GetLastError}
     * @return the exception to throw, carrying the function name and the error code
     * @throws IllegalArgumentException if {@code function} is blank
     */
    private static NativeVaultException win32Error(String function, int code) {
        if (StringUtils.isBlank(function)) {
            throw new IllegalArgumentException("Function must not be blank");
        }
        return new NativeVaultException(function + " failed with Win32 error " + code, null);
    }

    @Override
    public boolean store(char[] key, char[] secret) throws NativeVaultException {
        validateKey(key);
        validateSecret(secret);
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment targetNameSegment = null;
            MemorySegment secretSeg = null;
            char[] namespacedKey = null;
            try {
                namespacedKey = concatNamespaceAndKey(namespace, key);
                // TargetName is a wide C string: it MUST be NUL-terminated (2 bytes).
                targetNameSegment =
                        allocateTerminated(arena, namespacedKey, StandardCharsets.UTF_16LE);
                // The blob is a sized binary buffer: no terminator, and CredWrite copies it.
                secretSeg = allocateSegment(arena, secret, StandardCharsets.UTF_16LE);
                MemorySegment credentialSegment = arena.allocate(CREDENTIAL_LAYOUT);
                NativeCredentialRecord.FLAGS_HANDLE.set(credentialSegment, 0L, 0);
                NativeCredentialRecord.TYPE_HANDLE.set(credentialSegment, 0L, CRED_TYPE_GENERIC);
                NativeCredentialRecord.TARGET_NAME_HANDLE.set(
                        credentialSegment, 0L, targetNameSegment);
                NativeCredentialRecord.COMMENT_HANDLE.set(
                        credentialSegment, 0L, MemorySegment.NULL);
                NativeCredentialRecord.BLOB_SIZE_HANDLE.set(
                        credentialSegment, 0L, (int) secretSeg.byteSize());
                NativeCredentialRecord.BLOB_HANDLE.set(credentialSegment, 0L, secretSeg);
                NativeCredentialRecord.PERSIST_HANDLE.set(
                        credentialSegment, 0L, CRED_PERSIST_LOCAL_MACHINE);
                NativeCredentialRecord.ATTRIBUTE_COUNT_HANDLE.set(credentialSegment, 0L, 0);
                NativeCredentialRecord.ATTRIBUTES_HANDLE.set(
                        credentialSegment, 0L, MemorySegment.NULL);
                NativeCredentialRecord.TARGET_ALIAS_HANDLE.set(
                        credentialSegment, 0L, MemorySegment.NULL);
                NativeCredentialRecord.USER_NAME_HANDLE.set(
                        credentialSegment, 0L, MemorySegment.NULL);
                MemorySegment capture = arena.allocate(CAPTURE_LAYOUT);
                int status = (int) WRITE_HANDLE.invokeExact(capture, credentialSegment, 0);
                if (status == 0) {
                    throw win32Error("CredWriteW", lastError(capture));
                }
                return true;
            } finally {
                zeroFill(secretSeg);
                zeroFill(targetNameSegment);
                zeroFill(namespacedKey);
            }
        } catch (NativeVaultException e) {
            throw e;
        } catch (Throwable t) {
            if (t instanceof Error error) {
                throw error;
            }
            throw new NativeVaultException(
                    "Failed to store secret in Windows Credential Manager", t);
        }
    }

    /**
     * Reads the credential. On success returns the native CREDENTIAL pointer, which the caller must
     * release with {@link #freeCredential(MemorySegment)}; returns {@link MemorySegment#NULL} when
     * the credential does not exist.
     *
     * @param arena the arena used to allocate native output and capture segments
     * @param targetNameSegment the NUL-terminated wide string segment for TargetName
     * @return the native CREDENTIAL pointer or {@link MemorySegment#NULL} if not found
     * @throws IllegalArgumentException if {@code arena} or {@code targetNameSegment} is null
     * @throws NativeVaultException if the call fails for any reason other than "not found"
     */
    private static MemorySegment read(Arena arena, MemorySegment targetNameSegment)
            throws NativeVaultException {
        if (Objects.isNull(arena)) {
            throw new IllegalArgumentException("Arena cannot be null");
        }
        if (Objects.isNull(targetNameSegment)) {
            throw new IllegalArgumentException("TargetNameSegment cannot be null");
        }
        MemorySegment outCredPtr = arena.allocate(ValueLayout.ADDRESS);
        MemorySegment capture = arena.allocate(CAPTURE_LAYOUT);
        int status;
        try {
            status =
                    (int)
                            READ_HANDLE.invokeExact(
                                    capture, targetNameSegment, CRED_TYPE_GENERIC, 0, outCredPtr);
        } catch (Throwable t) { // NOSONAR
            throw nativeFailure("CredReadW failed", t);
        }
        if (status == 0) {
            int error = lastError(capture);
            if (error == ERROR_NOT_FOUND) {
                return MemorySegment.NULL;
            }
            throw win32Error("CredReadW", error);
        }
        MemorySegment raw = outCredPtr.get(ValueLayout.ADDRESS, 0);
        return isNullPointer(raw) ? MemorySegment.NULL : raw;
    }

    @Override
    public Optional<char[]> retrieve(char[] key) throws NativeVaultException {
        validateKey(key);
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment targetNameSegment = null;
            MemorySegment rawCredPtr = MemorySegment.NULL;
            char[] namespacedKey = null;
            try {
                namespacedKey = concatNamespaceAndKey(namespace, key);
                targetNameSegment =
                        allocateTerminated(arena, namespacedKey, StandardCharsets.UTF_16LE);
                rawCredPtr = read(arena, targetNameSegment);
                if (isNullPointer(rawCredPtr)) {
                    return Optional.empty();
                }
                MemorySegment credStruct = rawCredPtr.reinterpret(CREDENTIAL_LAYOUT.byteSize());
                NativeCredentialRecord credential = NativeCredentialRecord.fromSegment(credStruct);
                int blobSize = credential.credentialBlobSize();
                MemorySegment blobPtr = credential.credentialBlob();
                if (isNullPointer(blobPtr) || blobSize <= 0) {
                    return Optional.empty();
                }
                if (blobSize > WINDOWS_CREDENTIAL_MANAGER_MAX_SECRET_BYTE_SIZE) {
                    throw new NativeVaultException(
                            "Credential blob exceeds the Windows maximum: " + blobSize, null);
                }
                MemorySegment blob = blobPtr.reinterpret(blobSize);
                return Optional.of(decodeToChars(blob.asByteBuffer(), StandardCharsets.UTF_16LE));
            } finally {
                freeCredential(rawCredPtr);
                zeroFill(targetNameSegment);
                zeroFill(namespacedKey);
            }
        } catch (NativeVaultException e) {
            throw e;
        } catch (Throwable t) { // NOSONAR
            if (t instanceof Error error) {
                throw error;
            }
            throw new NativeVaultException(
                    "Failed to retrieve secret from Windows Credential Manager", t);
        }
    }

    /**
     * Frees the raw credential pointer and zero-fills its internal blob.
     *
     * @param rawCredPtr the raw credential pointer
     * @throws IllegalArgumentException if {@code rawCredPtr} is null
     * @throws NativeVaultException if CredFree fails
     */
    private static void freeCredential(MemorySegment rawCredPtr) throws NativeVaultException {
        if (Objects.isNull(rawCredPtr)) {
            throw new IllegalArgumentException("RawCredPtr cannot be null");
        }
        if (isNullPointer(rawCredPtr)) {
            return;
        }
        MemorySegment credStruct = rawCredPtr.reinterpret(CREDENTIAL_LAYOUT.byteSize());
        NativeCredentialRecord credential = NativeCredentialRecord.fromSegment(credStruct);
        int blobSize = credential.credentialBlobSize();
        MemorySegment blobPtr = credential.credentialBlob();
        if (!isNullPointer(blobPtr) && blobSize > 0) {
            zeroFill(blobPtr.reinterpret(blobSize));
        }
        try {
            CRED_FREE_HANDLE.invokeExact(rawCredPtr);
        } catch (Throwable t) { // NOSONAR
            throw nativeFailure("CredFree failed", t);
        }
    }

    @Override
    public boolean delete(char[] key) throws NativeVaultException {
        validateKey(key);
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment targetNameSegment = null;
            char[] namespacedKey = null;
            try {
                namespacedKey = concatNamespaceAndKey(namespace, key);
                targetNameSegment =
                        allocateTerminated(arena, namespacedKey, StandardCharsets.UTF_16LE);
                MemorySegment capture = arena.allocate(CAPTURE_LAYOUT);
                int status =
                        (int)
                                DELETE_HANDLE.invokeExact(
                                        capture, targetNameSegment, CRED_TYPE_GENERIC, 0);
                if (status != 0) {
                    return true;
                }
                int error = lastError(capture);
                if (error == ERROR_NOT_FOUND) {
                    return false;
                }
                throw win32Error("CredDeleteW", error);
            } finally {
                zeroFill(targetNameSegment);
                zeroFill(namespacedKey);
            }
        } catch (NativeVaultException e) {
            throw e;
        } catch (Throwable t) {
            if (t instanceof Error error) {
                throw error;
            }
            throw new NativeVaultException(
                    "Failed to delete secret from Windows Credential Manager", t);
        }
    }

    @Override
    public boolean exists(char[] key) throws NativeVaultException {
        validateKey(key);
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment targetNameSegment = null;
            MemorySegment rawCredPtr = MemorySegment.NULL;
            char[] namespacedKey = null;
            try {
                namespacedKey = concatNamespaceAndKey(namespace, key);
                targetNameSegment =
                        allocateTerminated(arena, namespacedKey, StandardCharsets.UTF_16LE);
                rawCredPtr = read(arena, targetNameSegment);
                return !isNullPointer(rawCredPtr);
            } finally {
                freeCredential(rawCredPtr);
                zeroFill(targetNameSegment);
                zeroFill(namespacedKey);
            }
        } catch (NativeVaultException e) {
            throw e;
        } catch (Throwable t) { // NOSONAR
            if (t instanceof Error error) {
                throw error;
            }
            throw new NativeVaultException(
                    "Failed to check secret existence in Windows Credential Manager", t);
        }
    }
}
