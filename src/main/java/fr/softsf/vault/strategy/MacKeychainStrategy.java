/*
 * NativeVault - Copyright © 2026-present SOFT64.FR Lob2018
 * Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
 * See the full license at: https://github.com/Lob2018/native-vault/blob/main/LICENSE
 */
package fr.softsf.vault.strategy;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

import org.apache.commons.lang3.StringUtils;

import fr.softsf.vault.exception.NativeVaultException;
import fr.softsf.vault.internal.CrossPlatformVaultLoader;

/**
 * macOS Keychain implementation of the VaultStrategy interface utilizing the FFM API with proper
 * CoreFoundation dictionary allocation, OSStatus reporting, guaranteed native resource release and
 * heap memory hygiene.
 *
 * <p>Items are generic passwords identified by {@code kSecAttrService = namespace} and {@code
 * kSecAttrAccount = key}.
 *
 * @see <a href="https://developer.apple.com/documentation/security/keychain-services">Keychain
 *     Services Reference</a>
 * @see <a href="https://developer.apple.com/documentation/corefoundation">CoreFoundation
 *     Reference</a>
 */
public final class MacKeychainStrategy extends AbstractVaultStrategy {
    private static final String LIB_PATH =
            "/System/Library/Frameworks/Security.framework/Security"; // NOSONAR
    private static final String CF_LIB_PATH =
            "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation"; // NOSONAR
    private static final int K_CF_STRING_ENCODING_UTF8 = 0x08000000;
    private static final int ERR_SEC_DUPLICATE_ITEM = -25299;
    private static final int ERR_SEC_ITEM_NOT_FOUND = -25300;

    private static final MethodHandle SEC_ITEM_ADD;
    private static final MethodHandle SEC_ITEM_UPDATE;
    private static final MethodHandle SEC_ITEM_COPY_MATCHING;
    private static final MethodHandle SEC_ITEM_DELETE;

    private static final MethodHandle CF_STRING_CREATE_WITH_C_STRING;
    private static final MethodHandle CF_DATA_CREATE;
    private static final MethodHandle CF_DICTIONARY_CREATE;
    private static final MethodHandle CF_DATA_GET_BYTE_PTR;
    private static final MethodHandle CF_DATA_GET_LENGTH;
    private static final MethodHandle CF_RELEASE;

    private static final MemorySegment K_SEC_CLASS;
    private static final MemorySegment K_SEC_CLASS_GENERIC_PASSWORD;
    private static final MemorySegment K_SEC_ATTR_SERVICE;
    private static final MemorySegment K_SEC_ATTR_ACCOUNT;
    private static final MemorySegment K_SEC_VALUE_DATA;
    private static final MemorySegment K_SEC_RETURN_DATA;
    private static final MemorySegment K_SEC_MATCH_LIMIT;
    private static final MemorySegment K_SEC_MATCH_LIMIT_ONE;
    private static final MemorySegment K_CF_BOOLEAN_TRUE;

    /** Addresses of the callback STRUCTS themselves (not values read from them). */
    private static final MemorySegment K_CF_TYPE_DICTIONARY_KEY_CALLBACKS;

    private static final MemorySegment K_CF_TYPE_DICTIONARY_VALUE_CALLBACKS;

    private final char[] namespace;

    private static final String SEC_ITEM_COPY_MATCHING_NAME = "SecItemCopyMatching";

    static {
        try {
            SEC_ITEM_ADD =
                    CrossPlatformVaultLoader.loadNativeFunction(
                            LIB_PATH,
                            "SecItemAdd",
                            FunctionDescriptor.of(
                                    ValueLayout.JAVA_INT,
                                    ValueLayout.ADDRESS,
                                    ValueLayout.ADDRESS));
            SEC_ITEM_UPDATE =
                    CrossPlatformVaultLoader.loadNativeFunction(
                            LIB_PATH,
                            "SecItemUpdate",
                            FunctionDescriptor.of(
                                    ValueLayout.JAVA_INT,
                                    ValueLayout.ADDRESS,
                                    ValueLayout.ADDRESS));
            SEC_ITEM_COPY_MATCHING =
                    CrossPlatformVaultLoader.loadNativeFunction(
                            LIB_PATH,
                            SEC_ITEM_COPY_MATCHING_NAME,
                            FunctionDescriptor.of(
                                    ValueLayout.JAVA_INT,
                                    ValueLayout.ADDRESS,
                                    ValueLayout.ADDRESS));
            SEC_ITEM_DELETE =
                    CrossPlatformVaultLoader.loadNativeFunction(
                            LIB_PATH,
                            "SecItemDelete",
                            FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS));

            CF_STRING_CREATE_WITH_C_STRING =
                    CrossPlatformVaultLoader.loadNativeFunction(
                            CF_LIB_PATH,
                            "CFStringCreateWithCString",
                            FunctionDescriptor.of(
                                    ValueLayout.ADDRESS,
                                    ValueLayout.ADDRESS,
                                    ValueLayout.ADDRESS,
                                    ValueLayout.JAVA_INT));
            CF_DATA_CREATE =
                    CrossPlatformVaultLoader.loadNativeFunction(
                            CF_LIB_PATH,
                            "CFDataCreate",
                            FunctionDescriptor.of(
                                    ValueLayout.ADDRESS,
                                    ValueLayout.ADDRESS,
                                    ValueLayout.ADDRESS,
                                    ValueLayout.JAVA_LONG));
            CF_DICTIONARY_CREATE =
                    CrossPlatformVaultLoader.loadNativeFunction(
                            CF_LIB_PATH,
                            "CFDictionaryCreate",
                            FunctionDescriptor.of(
                                    ValueLayout.ADDRESS,
                                    ValueLayout.ADDRESS,
                                    ValueLayout.ADDRESS,
                                    ValueLayout.ADDRESS,
                                    ValueLayout.JAVA_LONG,
                                    ValueLayout.ADDRESS,
                                    ValueLayout.ADDRESS));
            CF_DATA_GET_BYTE_PTR =
                    CrossPlatformVaultLoader.loadNativeFunction(
                            CF_LIB_PATH,
                            "CFDataGetBytePtr",
                            FunctionDescriptor.of(ValueLayout.ADDRESS, ValueLayout.ADDRESS));
            CF_DATA_GET_LENGTH =
                    CrossPlatformVaultLoader.loadNativeFunction(
                            CF_LIB_PATH,
                            "CFDataGetLength",
                            FunctionDescriptor.of(ValueLayout.JAVA_LONG, ValueLayout.ADDRESS));
            CF_RELEASE =
                    CrossPlatformVaultLoader.loadNativeFunction(
                            CF_LIB_PATH,
                            "CFRelease",
                            FunctionDescriptor.ofVoid(ValueLayout.ADDRESS));

            SymbolLookup secLookup = SymbolLookup.libraryLookup(LIB_PATH, Arena.global());
            SymbolLookup cfLookup = SymbolLookup.libraryLookup(CF_LIB_PATH, Arena.global());

            // These exported symbols are CFStringRef / CFBooleanRef VARIABLES: dereference them.
            K_SEC_CLASS = constant(secLookup, "kSecClass");
            K_SEC_CLASS_GENERIC_PASSWORD = constant(secLookup, "kSecClassGenericPassword");
            K_SEC_ATTR_SERVICE = constant(secLookup, "kSecAttrService");
            K_SEC_ATTR_ACCOUNT = constant(secLookup, "kSecAttrAccount");
            K_SEC_VALUE_DATA = constant(secLookup, "kSecValueData");
            K_SEC_RETURN_DATA = constant(secLookup, "kSecReturnData");
            K_SEC_MATCH_LIMIT = constant(secLookup, "kSecMatchLimit");
            K_SEC_MATCH_LIMIT_ONE = constant(secLookup, "kSecMatchLimitOne");
            K_CF_BOOLEAN_TRUE = constant(cfLookup, "kCFBooleanTrue");
            // These two are STRUCTS: CFDictionaryCreate expects their ADDRESS.
            K_CF_TYPE_DICTIONARY_KEY_CALLBACKS =
                    cfLookup.find("kCFTypeDictionaryKeyCallBacks").orElseThrow();
            K_CF_TYPE_DICTIONARY_VALUE_CALLBACKS =
                    cfLookup.find("kCFTypeDictionaryValueCallBacks").orElseThrow();
        } catch (Throwable t) { // NOSONAR
            if (t instanceof Error error) {
                throw error;
            }
            throw new ExceptionInInitializerError(t);
        }
    }

    /**
     * Reads an exported Security / CoreFoundation constant.
     *
     * <p>Symbols such as {@code kSecClass} or {@code kCFBooleanTrue} are global variables holding a
     * CoreFoundation reference: the symbol address points to the variable, so it is dereferenced
     * here to obtain the reference itself.
     *
     * @param lookup the lookup of the library exporting the symbol
     * @param name the exported symbol name
     * @return the CoreFoundation reference stored in the variable
     * @throws IllegalArgumentException if {@code lookup} is null or {@code name} is blank
     * @throws java.util.NoSuchElementException if the symbol is not exported by the library
     */
    private static MemorySegment constant(SymbolLookup lookup, String name) {
        if (Objects.isNull(lookup)) {
            throw new IllegalArgumentException("Lookup cannot be null");
        }
        if (StringUtils.isBlank(name)) {
            throw new IllegalArgumentException("Name must not be blank");
        }
        return lookup.find(name).orElseThrow().reinterpret(8).get(ValueLayout.ADDRESS, 0);
    }

    /**
     * Initializes a new instance of the {@code MacKeychainStrategy} with a custom namespace.
     *
     * @param namespace the isolated namespace character array used as the Keychain service name
     * @throws IllegalArgumentException if {@code namespace} is null, empty, contains NUL or is too
     *     long
     */
    public MacKeychainStrategy(char[] namespace) {
        validateKey(namespace);
        this.namespace = namespace.clone();
    }

    /**
     * Builds the exception reporting a failed Keychain call.
     *
     * @param function the name of the native function that failed
     * @param status the {@code OSStatus} code it returned
     * @return the exception to throw, carrying the function name and the status code
     * @throws IllegalArgumentException if {@code function} is blank
     */
    private static NativeVaultException osStatusError(String function, int status) {
        if (StringUtils.isBlank(function)) {
            throw new IllegalArgumentException("Function must not be blank");
        }
        return new NativeVaultException(function + " failed with OSStatus " + status, null);
    }

    /** A Keychain operation run with an arena and a list of CoreFoundation objects to release. */
    @FunctionalInterface
    private interface KeychainTask<T> {
        T run(Arena arena, List<MemorySegment> refs) throws NativeVaultException;
    }

    /**
     * Runs a task, then releases every tracked CoreFoundation object. If the task fails, its
     * exception is the one reported: a failure while releasing is attached to it as suppressed
     * instead of replacing it.
     *
     * @param failureMessage the message used when wrapping unexpected runtime failures
     * @param task the Keychain operation to execute
     * @param <T> the return type of the operation
     * @return the result of the task
     * @throws IllegalArgumentException if {@code failureMessage} is blank or {@code task} is null
     * @throws NativeVaultException if the task or resource release fails
     */
    private <T> T withKeychain(String failureMessage, KeychainTask<T> task)
            throws NativeVaultException {
        if (StringUtils.isBlank(failureMessage)) {
            throw new IllegalArgumentException("FailureMessage must not be blank");
        }
        if (Objects.isNull(task)) {
            throw new IllegalArgumentException("Task cannot be null");
        }
        try (Arena arena = Arena.ofConfined()) {
            List<MemorySegment> refs = new ArrayList<>();
            T result;
            try {
                result = task.run(arena, refs);
            } catch (NativeVaultException e) {
                releaseQuietly(refs, e);
                throw e;
            } catch (RuntimeException e) {
                releaseQuietly(refs, e);
                throw new NativeVaultException(failureMessage, e);
            }
            releaseAll(refs);
            return result;
        }
    }

    /**
     * Releases the tracked CoreFoundation objects after a failed operation without hiding that
     * failure: if the release itself fails, its exception is attached to {@code primary} as a
     * suppressed exception.
     *
     * @param refs the CoreFoundation objects to release
     * @param primary the exception of the failed operation, which will be thrown by the caller
     * @throws IllegalArgumentException if {@code refs} or {@code primary} is null
     */
    private static void releaseQuietly(List<MemorySegment> refs, Exception primary) {
        if (Objects.isNull(refs)) {
            throw new IllegalArgumentException("Refs cannot be null");
        }
        if (Objects.isNull(primary)) {
            throw new IllegalArgumentException("Primary exception cannot be null");
        }
        try {
            releaseAll(refs);
        } catch (NativeVaultException releaseFailure) {
            primary.addSuppressed(releaseFailure);
        }
    }

    @Override
    public boolean store(char[] key, char[] secret) throws NativeVaultException {
        validateKey(key);
        validateSecret(secret);
        return withKeychain(
                "Failed to store secret in macOS Keychain",
                (arena, refs) -> {
                    MemorySegment service = track(refs, createCFString(arena, namespace));
                    MemorySegment account = track(refs, createCFString(arena, key));
                    MemorySegment data = track(refs, createCFData(arena, secret));
                    MemorySegment addDict =
                            track(
                                    refs,
                                    createDictionary(
                                            arena,
                                            new MemorySegment[] {
                                                K_SEC_CLASS,
                                                K_SEC_ATTR_SERVICE,
                                                K_SEC_ATTR_ACCOUNT,
                                                K_SEC_VALUE_DATA
                                            },
                                            new MemorySegment[] {
                                                K_SEC_CLASS_GENERIC_PASSWORD, service, account, data
                                            }));
                    int status = secItemAdd(addDict);
                    if (status == ERR_SEC_DUPLICATE_ITEM) {
                        MemorySegment query = track(refs, identityQuery(arena, service, account));
                        MemorySegment changes =
                                track(
                                        refs,
                                        createDictionary(
                                                arena,
                                                new MemorySegment[] {K_SEC_VALUE_DATA},
                                                new MemorySegment[] {data}));
                        status = secItemUpdate(query, changes);
                        if (status != 0) {
                            throw osStatusError("SecItemUpdate", status);
                        }
                        return true;
                    }
                    if (status != 0) {
                        throw osStatusError("SecItemAdd", status);
                    }
                    return true;
                });
    }

    @Override
    public Optional<char[]> retrieve(char[] key) throws NativeVaultException {
        validateKey(key);
        return withKeychain(
                "Failed to retrieve secret from macOS Keychain",
                (arena, refs) -> {
                    MemorySegment service = track(refs, createCFString(arena, namespace));
                    MemorySegment account = track(refs, createCFString(arena, key));
                    MemorySegment query =
                            track(
                                    refs,
                                    createDictionary(
                                            arena,
                                            new MemorySegment[] {
                                                K_SEC_CLASS,
                                                K_SEC_ATTR_SERVICE,
                                                K_SEC_ATTR_ACCOUNT,
                                                K_SEC_RETURN_DATA,
                                                K_SEC_MATCH_LIMIT
                                            },
                                            new MemorySegment[] {
                                                K_SEC_CLASS_GENERIC_PASSWORD,
                                                service,
                                                account,
                                                K_CF_BOOLEAN_TRUE,
                                                K_SEC_MATCH_LIMIT_ONE
                                            }));
                    MemorySegment result = arena.allocate(ValueLayout.ADDRESS);
                    int status = secItemCopyMatching(query, result);
                    if (status == ERR_SEC_ITEM_NOT_FOUND) {
                        return Optional.empty();
                    }
                    if (status != 0) {
                        throw osStatusError(SEC_ITEM_COPY_MATCHING_NAME, status);
                    }
                    MemorySegment dataRef = track(refs, result.get(ValueLayout.ADDRESS, 0));
                    if (isNullPointer(dataRef)) {
                        return Optional.empty();
                    }
                    long length = cfDataLength(dataRef);
                    MemorySegment bytePtr = cfDataBytePtr(dataRef);
                    if (length <= 0 || isNullPointer(bytePtr)) {
                        return Optional.empty();
                    }
                    return Optional.of(
                            decodeToChars(
                                    bytePtr.reinterpret(length).asByteBuffer(),
                                    StandardCharsets.UTF_8));
                });
    }

    @Override
    public boolean delete(char[] key) throws NativeVaultException {
        validateKey(key);
        return withKeychain(
                "Failed to delete secret from macOS Keychain",
                (arena, refs) -> {
                    MemorySegment service = track(refs, createCFString(arena, namespace));
                    MemorySegment account = track(refs, createCFString(arena, key));
                    MemorySegment query = track(refs, identityQuery(arena, service, account));
                    int status = secItemDelete(query);
                    if (status == 0) {
                        return true;
                    }
                    if (status == ERR_SEC_ITEM_NOT_FOUND) {
                        return false;
                    }
                    throw osStatusError("SecItemDelete", status);
                });
    }

    @Override
    public boolean exists(char[] key) throws NativeVaultException {
        validateKey(key);
        return withKeychain(
                "Failed to check secret existence in macOS Keychain",
                (arena, refs) -> {
                    MemorySegment service = track(refs, createCFString(arena, namespace));
                    MemorySegment account = track(refs, createCFString(arena, key));
                    MemorySegment query =
                            track(
                                    refs,
                                    createDictionary(
                                            arena,
                                            new MemorySegment[] {
                                                K_SEC_CLASS,
                                                K_SEC_ATTR_SERVICE,
                                                K_SEC_ATTR_ACCOUNT,
                                                K_SEC_MATCH_LIMIT
                                            },
                                            new MemorySegment[] {
                                                K_SEC_CLASS_GENERIC_PASSWORD,
                                                service,
                                                account,
                                                K_SEC_MATCH_LIMIT_ONE
                                            }));
                    MemorySegment result = arena.allocate(ValueLayout.ADDRESS);
                    int status = secItemCopyMatching(query, result);
                    if (status == 0) {
                        track(refs, result.get(ValueLayout.ADDRESS, 0));
                        return true;
                    }
                    if (status == ERR_SEC_ITEM_NOT_FOUND) {
                        return false;
                    }
                    throw osStatusError(SEC_ITEM_COPY_MATCHING_NAME, status);
                });
    }

    /**
     * Calls {@code SecItemAdd} to add a new item to the Keychain.
     *
     * @param dict the dictionary describing the item (class, service, account, value data)
     * @return the {@code OSStatus} result ({@code 0} on success)
     * @throws IllegalArgumentException if {@code dict} is null
     * @throws NativeVaultException if the native call itself fails
     */
    private static int secItemAdd(MemorySegment dict) throws NativeVaultException {
        if (Objects.isNull(dict)) {
            throw new IllegalArgumentException("Dict cannot be null");
        }
        try {
            return (int) SEC_ITEM_ADD.invokeExact(dict, MemorySegment.NULL);
        } catch (Throwable t) { // NOSONAR
            throw nativeFailure("SecItemAdd failed", t);
        }
    }

    /**
     * Calls {@code SecItemUpdate} to modify an existing Keychain item.
     *
     * @param query the dictionary identifying the item (class, service, account)
     * @param changes the dictionary holding the attributes to update
     * @return the {@code OSStatus} result ({@code 0} on success)
     * @throws IllegalArgumentException if {@code query} or {@code changes} is null
     * @throws NativeVaultException if the native call itself fails
     */
    private static int secItemUpdate(MemorySegment query, MemorySegment changes)
            throws NativeVaultException {
        if (Objects.isNull(query)) {
            throw new IllegalArgumentException("Query cannot be null");
        }
        if (Objects.isNull(changes)) {
            throw new IllegalArgumentException("Changes cannot be null");
        }
        try {
            return (int) SEC_ITEM_UPDATE.invokeExact(query, changes);
        } catch (Throwable t) { // NOSONAR
            throw nativeFailure("SecItemUpdate failed", t);
        }
    }

    /**
     * Calls {@code SecItemCopyMatching} to search the Keychain.
     *
     * @param query the dictionary describing the search
     * @param result the out parameter receiving the matching object, if one was requested
     * @return the {@code OSStatus} result ({@code 0} on success, {@code errSecItemNotFound} when no
     *     item matches)
     * @throws IllegalArgumentException if {@code query} or {@code result} is null
     * @throws NativeVaultException if the native call itself fails
     */
    private static int secItemCopyMatching(MemorySegment query, MemorySegment result)
            throws NativeVaultException {
        if (Objects.isNull(query)) {
            throw new IllegalArgumentException("Query cannot be null");
        }
        if (Objects.isNull(result)) {
            throw new IllegalArgumentException("Result cannot be null");
        }
        try {
            return (int) SEC_ITEM_COPY_MATCHING.invokeExact(query, result);
        } catch (Throwable t) { // NOSONAR
            throw nativeFailure("SecItemCopyMatching failed", t);
        }
    }

    /**
     * Calls {@code SecItemDelete} to remove the Keychain items matching a query.
     *
     * @param query the dictionary identifying the item (class, service, account)
     * @return the {@code OSStatus} result ({@code 0} on success, {@code errSecItemNotFound} when no
     *     item matches)
     * @throws IllegalArgumentException if {@code query} is null
     * @throws NativeVaultException if the native call itself fails
     */
    private static int secItemDelete(MemorySegment query) throws NativeVaultException {
        if (Objects.isNull(query)) {
            throw new IllegalArgumentException("Query cannot be null");
        }
        try {
            return (int) SEC_ITEM_DELETE.invokeExact(query);
        } catch (Throwable t) { // NOSONAR
            throw nativeFailure("SecItemDelete failed", t);
        }
    }

    /**
     * Calls {@code CFDataGetLength} to get the size of a CoreFoundation data object.
     *
     * @param data the {@code CFDataRef}
     * @return the number of bytes it holds
     * @throws IllegalArgumentException if {@code data} is null
     * @throws NativeVaultException if the native call fails
     */
    private static long cfDataLength(MemorySegment data) throws NativeVaultException {
        if (Objects.isNull(data)) {
            throw new IllegalArgumentException("Data cannot be null");
        }
        try {
            return (long) CF_DATA_GET_LENGTH.invokeExact(data);
        } catch (Throwable t) { // NOSONAR
            throw nativeFailure("CFDataGetLength failed", t);
        }
    }

    /**
     * Calls {@code CFDataGetBytePtr} to get a pointer to the bytes of a CoreFoundation data object.
     * The memory belongs to the data object and is valid until it is released.
     *
     * @param data the {@code CFDataRef}
     * @return a pointer to its bytes, without size information (use {@link #cfDataLength})
     * @throws IllegalArgumentException if {@code data} is null
     * @throws NativeVaultException if the native call fails
     */
    private static MemorySegment cfDataBytePtr(MemorySegment data) throws NativeVaultException {
        if (Objects.isNull(data)) {
            throw new IllegalArgumentException("Data cannot be null");
        }
        try {
            return (MemorySegment) CF_DATA_GET_BYTE_PTR.invokeExact(data);
        } catch (Throwable t) { // NOSONAR
            throw nativeFailure("CFDataGetBytePtr failed", t);
        }
    }

    /**
     * Calls {@code CFRelease} to release a CoreFoundation object.
     *
     * @param ref the non-null CoreFoundation reference to release
     * @throws IllegalArgumentException if {@code ref} is null
     * @throws NativeVaultException if the native call fails
     */
    private static void cfRelease(MemorySegment ref) throws NativeVaultException {
        if (Objects.isNull(ref)) {
            throw new IllegalArgumentException("Ref cannot be null");
        }
        try {
            CF_RELEASE.invokeExact(ref);
        } catch (Throwable t) { // NOSONAR
            throw nativeFailure("CFRelease failed", t);
        }
    }

    /**
     * Builds the query identifying one Keychain item: class (generic password), service (namespace)
     * and account (key).
     *
     * @param arena the memory arena used for the dictionary's key and value arrays
     * @param service the {@code CFStringRef} of the service (namespace)
     * @param account the {@code CFStringRef} of the account (key)
     * @return the created dictionary, to be released by the caller
     * @throws IllegalArgumentException if {@code arena}, {@code service}, or {@code account} is
     *     null
     * @throws NativeVaultException if the dictionary cannot be created
     */
    private static MemorySegment identityQuery(
            Arena arena, MemorySegment service, MemorySegment account) throws NativeVaultException {
        if (Objects.isNull(arena)) {
            throw new IllegalArgumentException("Arena cannot be null");
        }
        if (Objects.isNull(service)) {
            throw new IllegalArgumentException("Service cannot be null");
        }
        if (Objects.isNull(account)) {
            throw new IllegalArgumentException("Account cannot be null");
        }
        return createDictionary(
                arena,
                new MemorySegment[] {K_SEC_CLASS, K_SEC_ATTR_SERVICE, K_SEC_ATTR_ACCOUNT},
                new MemorySegment[] {K_SEC_CLASS_GENERIC_PASSWORD, service, account});
    }

    /**
     * Registers a CoreFoundation object so that it is released once the operation ends, and returns
     * it unchanged to allow inline use. A null pointer is ignored, because there is nothing to
     * release.
     *
     * @param refs the list of objects to release at the end of the operation
     * @param ref the CoreFoundation reference to register, possibly null
     * @return {@code ref}, unchanged
     * @throws IllegalArgumentException if {@code refs} is null
     */
    private static MemorySegment track(List<MemorySegment> refs, MemorySegment ref) {
        if (Objects.isNull(refs)) {
            throw new IllegalArgumentException("Refs cannot be null");
        }
        if (!isNullPointer(ref)) {
            refs.add(ref);
        }
        return ref;
    }

    /**
     * Checks that a CoreFoundation creation function returned an object. These functions return
     * NULL on failure, which would otherwise be passed silently to the next native call.
     *
     * @param ref the reference returned by the creation function
     * @param what a short description of the created object, used in the exception message
     * @throws IllegalArgumentException if {@code what} is blank
     * @throws NativeVaultException if {@code ref} is a null pointer
     */
    private static void requireCreated(MemorySegment ref, String what) throws NativeVaultException {
        if (StringUtils.isBlank(what)) {
            throw new IllegalArgumentException("What must not be blank");
        }
        if (isNullPointer(ref)) {
            throw new NativeVaultException("CoreFoundation failed to create " + what, null);
        }
    }

    /**
     * Creates a CoreFoundation dictionary from the provided keys and values arrays.
     *
     * @param arena the memory arena used for allocations
     * @param keys the array of memory segments representing dictionary keys
     * @param values the array of memory segments representing dictionary values
     * @return the created CoreFoundation dictionary, to be released by the caller
     * @throws IllegalArgumentException if {@code arena} is null, {@code keys} is null or empty,
     *     {@code values} is null or does not match {@code keys} length, or any key/value element is
     *     null
     * @throws NativeVaultException if the native call fails
     */
    private static MemorySegment createDictionary(
            Arena arena, MemorySegment[] keys, MemorySegment[] values) throws NativeVaultException {
        if (Objects.isNull(arena)) {
            throw new IllegalArgumentException("Arena cannot be null");
        }
        if (Objects.isNull(keys)) {
            throw new IllegalArgumentException("Keys cannot be null");
        }
        if (keys.length == 0) {
            throw new IllegalArgumentException("Keys cannot be empty");
        }
        if (Objects.isNull(values)) {
            throw new IllegalArgumentException("Values cannot be null");
        }
        if (values.length != keys.length) {
            throw new IllegalArgumentException("Values must match keys");
        }
        int size = keys.length;
        MemorySegment keysArray = arena.allocate(ValueLayout.ADDRESS, size);
        MemorySegment valuesArray = arena.allocate(ValueLayout.ADDRESS, size);
        for (int i = 0; i < size; i++) {
            if (Objects.isNull(keys[i])) {
                throw new IllegalArgumentException("Key at index " + i + " cannot be null");
            }
            if (Objects.isNull(values[i])) {
                throw new IllegalArgumentException("Value at index " + i + " cannot be null");
            }
            keysArray.setAtIndex(ValueLayout.ADDRESS, i, keys[i]);
            valuesArray.setAtIndex(ValueLayout.ADDRESS, i, values[i]);
        }
        MemorySegment dict;
        try {
            dict =
                    (MemorySegment)
                            CF_DICTIONARY_CREATE.invokeExact(
                                    MemorySegment.NULL,
                                    keysArray,
                                    valuesArray,
                                    (long) size,
                                    K_CF_TYPE_DICTIONARY_KEY_CALLBACKS,
                                    K_CF_TYPE_DICTIONARY_VALUE_CALLBACKS);
        } catch (Throwable t) { // NOSONAR
            throw nativeFailure("CFDictionaryCreate failed", t);
        }
        requireCreated(dict, "dictionary");
        return dict;
    }

    /**
     * Releases the tracked CoreFoundation objects (CFRelease), whatever happened before. Every
     * object is released even if one release fails; the first failure is then reported.
     *
     * @param refs the list of CoreFoundation objects to release
     * @throws IllegalArgumentException if {@code refs} is null
     * @throws NativeVaultException if releasing any object fails
     */
    private static void releaseAll(List<MemorySegment> refs) throws NativeVaultException {
        if (Objects.isNull(refs)) {
            throw new IllegalArgumentException("Refs cannot be null");
        }
        NativeVaultException failure = null;
        for (MemorySegment ref : refs) {
            try {
                cfRelease(ref);
            } catch (NativeVaultException e) {
                if (failure == null) {
                    failure = e;
                }
            }
        }
        if (failure != null) {
            throw failure;
        }
    }

    /**
     * Creates a CoreFoundation string from the given character data (CoreFoundation copies it).
     *
     * @param arena the memory arena used for allocations
     * @param chars the character array data
     * @return the created CFString, to be released by the caller
     * @throws IllegalArgumentException if {@code arena} or {@code chars} is null, or if {@code
     *     chars} is empty
     * @throws NativeVaultException if the native call fails
     */
    private static MemorySegment createCFString(Arena arena, char[] chars)
            throws NativeVaultException {
        if (Objects.isNull(arena)) {
            throw new IllegalArgumentException("Arena cannot be null");
        }
        if (Objects.isNull(chars)) {
            throw new IllegalArgumentException("Chars cannot be null");
        }
        if (chars.length == 0) {
            throw new IllegalArgumentException("Chars cannot be empty");
        }
        MemorySegment cStr = allocateTerminated(arena, chars, StandardCharsets.UTF_8);
        try {
            MemorySegment str =
                    (MemorySegment)
                            CF_STRING_CREATE_WITH_C_STRING.invokeExact(
                                    MemorySegment.NULL, cStr, K_CF_STRING_ENCODING_UTF8);
            requireCreated(str, "string");
            return str;
        } catch (Throwable t) { // NOSONAR
            throw nativeFailure("CFStringCreateWithCString failed", t);
        } finally {
            zeroFill(cStr);
        }
    }

    /**
     * Creates a CoreFoundation data object from the given character data (CoreFoundation copies
     * it).
     *
     * @param arena the memory arena used for allocations
     * @param chars the character array data
     * @return the created CFData, to be released by the caller
     * @throws IllegalArgumentException if {@code arena} or {@code chars} is null, or if {@code
     *     chars} is empty
     * @throws NativeVaultException if the native call fails
     */
    private static MemorySegment createCFData(Arena arena, char[] chars)
            throws NativeVaultException {
        if (Objects.isNull(arena)) {
            throw new IllegalArgumentException("Arena cannot be null");
        }
        if (Objects.isNull(chars)) {
            throw new IllegalArgumentException("Chars cannot be null");
        }
        if (chars.length == 0) {
            throw new IllegalArgumentException("Chars cannot be empty");
        }
        MemorySegment dataSeg = allocateSegment(arena, chars, StandardCharsets.UTF_8);
        try {
            MemorySegment data =
                    (MemorySegment)
                            CF_DATA_CREATE.invokeExact(
                                    MemorySegment.NULL, dataSeg, dataSeg.byteSize());
            requireCreated(data, "data");
            return data;
        } catch (Throwable t) { // NOSONAR
            throw nativeFailure("CFDataCreate failed", t);
        } finally {
            zeroFill(dataSeg);
        }
    }
}
