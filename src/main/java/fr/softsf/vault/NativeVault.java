/*
 * NativeVault - Copyright © 2026-present SOFT64.FR Lob2018
 * Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
 * See the full license at: https://github.com/Lob2018/native-vault/blob/main/LICENSE
 */
package fr.softsf.vault;

import java.util.Arrays;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;

import fr.softsf.vault.exception.NativeVaultException;
import fr.softsf.vault.strategy.LinuxKeyringStrategy;
import fr.softsf.vault.strategy.MacKeychainStrategy;
import fr.softsf.vault.strategy.VaultStrategy;
import fr.softsf.vault.strategy.WindowsCredentialManagerStrategy;

/**
 * Zero-JNI/JNA facade class managing native credential operations via the Project Panama Foreign
 * Function &amp; Memory (FFM) API. Designed exclusively for active user session secret stores in
 * desktop applications, featuring strict memory hygiene via {@code char[]} buffers and dynamic
 * strategy detection.
 *
 * <p>Keys and secrets must be managed as mutable {@code char[]} buffers and explicitly zero-filled
 * ({@code Arrays.fill(..., '\0')}) in a {@code finally} block to guarantee heap memory hygiene.
 *
 * <p>Interactions must be wrapped in a corresponding <b>catch (NativeVaultException |
 * LinkageError)</b> block to safely handle native linkage initialization and execution errors.
 *
 * <p><strong>Usage Example:</strong>
 *
 * <pre>{@code
 * // Unique namespace to avoid OS keychain collisions
 * char[] namespace = {'f', 'r', '.', 's', 'o', 'f', 't', 's', 'f', '.',
 *     'm', 'y', 'a', 'p', 'p'};
 * // The unique key to store
 * char[] key = {'u', 'n', 'i', 'q', 'u', 'e', 'k', 'e', 'y'};
 * // The secret to store
 * char[] secret = {'m', 'y', '-', 'c', 'r', 'i', 't', 'i', 'c', 'a', 'l',
 *     '-', 's', 'e', 'c', 'r', 'e', 't'};
 * try {
 *     // Initialize the native vault facade
 *     NativeVault vault = new NativeVault(namespace);
 *     // Upsert action: returns true if successfully stored, false otherwise
 *     boolean stored = vault.setSecret(key, secret);
 *     // Existence action: returns true if the secret exists, false otherwise
 *     boolean exists = vault.hasSecret(key);
 *     // Read action: returns Optional<char[]>
 *     vault.getSecret(key).ifPresent(rawSecret -> {
 *         try {
 *             // Process secret...
 *         } finally {
 *             Arrays.fill(rawSecret, '\0'); // Mandatory cleanup for secret buffer
 *         }
 *     });
 *     // Deletion action: returns true if successfully removed, false otherwise
 *     boolean removed = vault.removeSecret(key);
 * } catch (NativeVaultException | LinkageError e) {
 *     // Handle initialization or execution failures safely
 *     System.err.println("Failed to initialize or use native vault: " + e.getMessage());
 * } finally {
 *     Arrays.fill(namespace, '\0'); // Mandatory cleanup for namespace buffer
 *     Arrays.fill(key, '\0'); // Mandatory cleanup for key buffer
 *     Arrays.fill(secret, '\0'); // Mandatory cleanup for secret buffer
 * }
 * }</pre>
 */
public final class NativeVault {
    private static final Object INTEGRITY_CHECK_LOCK = new Object();

    /** Prefix reserved for the library: user keys starting with it are rejected. */
    static final String RESERVED_KEY_PREFIX = "__nv_";

    private static final char[] RESERVED_KEY_PREFIX_CHARS = RESERVED_KEY_PREFIX.toCharArray();

    /**
     * Fixed key of the self-test entry. Being fixed, a leftover (process killed mid-test) is simply
     * overwritten then removed by the next run.
     */
    private static final String INTEGRITY_TEST_KEY = RESERVED_KEY_PREFIX + "selftest__";

    /**
     * Returns the integrity test key character array.
     *
     * @return the integrity test key as a character array
     */
    static char[] getIntegrityTestKey() {
        return INTEGRITY_TEST_KEY.toCharArray();
    }

    private final VaultStrategy strategy;
    private final boolean verified;
    private final NativeVaultException initializationException;
    private volatile boolean allowReservedKeys;

    /**
     * Initializes a new instance of the native vault facade with a custom namespace.
     *
     * <p>The namespace is mapped per platform as follows:
     *
     * <ul>
     *   <li>Linux: {@code libsecret} schema name (key stored in the {@code key} attribute)
     *   <li>macOS: Keychain service name ({@code kSecAttrService}, with key stored in {@code
     *       kSecAttrAccount})
     *   <li>Windows: {@code TargetName} prefix ({@code namespace.key})
     * </ul>
     *
     * @param namespace the isolated namespace character array used as a {@code libsecret} schema
     *     name on Linux, {@code kSecAttrService} on macOS, or a {@code TargetName} prefix on
     *     Windows
     * @throws IllegalArgumentException if {@code namespace} is null or empty
     * @throws NativeVaultException if the strategy integrity check fails
     * @throws LinkageError if native library loading or linking fails
     */
    public NativeVault(char[] namespace) throws NativeVaultException {
        if (Objects.isNull(namespace) || namespace.length == 0) {
            throw new IllegalArgumentException("Namespace cannot be null or empty");
        }
        VaultStrategy detectedStrategy = null;
        boolean isVerified = false;
        NativeVaultException initEx = null;
        try {
            detectedStrategy = detect(namespace);
            this.allowReservedKeys = true;
            isVerified = executeIntegrityCheck(detectedStrategy);
        } catch (NativeVaultException e) {
            initEx = e;
        } catch (Exception e) {
            initEx = new NativeVaultException("Failed to initialize native vault strategy", e);
        } finally {
            this.allowReservedKeys = false;
        }
        this.strategy = detectedStrategy;
        this.verified = isVerified;
        this.initializationException = initEx;
        ensureUsable();
    }

    /**
     * Package-private setter intended exclusively for testing purposes, allowing internal test
     * suites to bypass the reserved key prefix restriction.
     *
     * @param allowReservedKeys true to permit reserved key prefixes, false otherwise
     */
    void setAllowReservedKeysForTest(boolean allowReservedKeys) {
        this.allowReservedKeys = allowReservedKeys;
    }

    /**
     * Detects and returns the appropriate native vault strategy based on the operating system.
     *
     * @param namespace the isolated namespace character array used as a {@code libsecret} schema
     *     name on Linux, {@code kSecAttrService} on macOS, or a {@code TargetName} prefix on
     *     Windows
     * @return the matching vault strategy
     * @throws IllegalArgumentException if {@code namespace} is null or empty
     * @throws UnsupportedOperationException if the operating system is not supported
     */
    private static VaultStrategy detect(char[] namespace) {
        if (Objects.isNull(namespace) || namespace.length == 0) {
            throw new IllegalArgumentException("Namespace cannot be null or empty");
        }
        String os = Objects.toString(System.getProperty("os.name"), "").toLowerCase(Locale.ROOT);
        return switch (os) {
            case String s when s.contains("win") -> new WindowsCredentialManagerStrategy(namespace);
            case String s when s.contains("mac") -> new MacKeychainStrategy(namespace);
            case String s when s.contains("nix") || s.contains("nux") ->
                    new LinuxKeyringStrategy(namespace);
            default ->
                    throw new UnsupportedOperationException("Unsupported operating system: " + os);
        };
    }

    /**
     * Executes the native vault integrity check sequence within a synchronized block to prevent
     * race conditions on the shared test key.
     *
     * @param strategy the vault strategy instance to verify
     * @return true if store, existence, retrieval, and deletion operations succeed
     * @throws NativeVaultException if an error occurs during the integrity check execution
     */
    @SuppressWarnings("java:S1181")
    private static boolean executeIntegrityCheck(VaultStrategy strategy)
            throws NativeVaultException {
        if (Objects.isNull(strategy)) {
            return false;
        }
        char[] testKey = getIntegrityTestKey();
        char[] testValue = {'t', 'e', 's', 't'};
        Optional<char[]> retrieved = Optional.empty();
        synchronized (INTEGRITY_CHECK_LOCK) {
            try {
                boolean stored = strategy.store(testKey, testValue);
                boolean exists = strategy.exists(testKey);
                retrieved = strategy.retrieve(testKey);
                boolean deleted = strategy.delete(testKey);
                return stored && exists && retrieved.isPresent() && deleted;
            } catch (Throwable t) {
                if (t instanceof Error error) {
                    throw error;
                }
                if (t instanceof NativeVaultException nativeVaultException) {
                    throw nativeVaultException;
                }
                throw new NativeVaultException(
                        "Native vault integrity check failed during initialization", t);
            } finally {
                retrieved.ifPresent(chars -> Arrays.fill(chars, '\0'));
                Arrays.fill(testKey, '\0');
                Arrays.fill(testValue, '\0');
            }
        }
    }

    /**
     * Ensures that a strategy is available before performing operations.
     *
     * @throws NativeVaultException if the integrity verification failed
     */
    private void ensureUsable() throws NativeVaultException {
        if (!verified || Objects.isNull(strategy)) {
            String message =
                    Objects.nonNull(initializationException)
                            ? initializationException.getMessage()
                            : "Integrity verification returned false.";
            throw new NativeVaultException(
                    "Native vault is not usable: " + message, initializationException);
        }
    }

    /**
     * Stores or updates a secret securely in the native credential store using character array
     * parameters. This operation acts as an upsert: if the key already exists, its value is
     * overwritten.
     *
     * @param key the credential identifier character array
     * @param secret the secret value character array to store
     * @return true if the secret was successfully stored, false otherwise
     * @throws IllegalArgumentException if {@code key} or {@code secret} is null or empty, or if key
     *     starts with reserved prefix
     * @throws NativeVaultException if an error occurs while storing the secret
     */
    @SuppressWarnings("java:S1181")
    public boolean setSecret(char[] key, char[] secret) throws NativeVaultException {
        if (Objects.isNull(key) || key.length == 0) {
            throw new IllegalArgumentException("Key cannot be null or empty");
        }
        checkReservedKey(key);
        if (Objects.isNull(secret) || secret.length == 0) {
            throw new IllegalArgumentException("Secret cannot be null or empty");
        }
        ensureUsable();
        try {
            return strategy.store(key, secret);
        } catch (Throwable t) {
            if (t instanceof Error error) {
                throw error;
            }
            if (t instanceof NativeVaultException nativeVaultException) {
                throw nativeVaultException;
            }
            throw new NativeVaultException("Failed to store secret in native store", t);
        }
    }

    /**
     * Checks whether the given key starts with the reserved library prefix without allocating a
     * {@link String}.
     *
     * @param key the key character array to check
     * @throws IllegalArgumentException if {@code key} is null or empty, or starts with the reserved
     *     prefix and reserved keys are not allowed
     */
    private void checkReservedKey(char[] key) {
        if (Objects.isNull(key)) {
            throw new IllegalArgumentException("Key cannot be null");
        }
        if (key.length == 0) {
            throw new IllegalArgumentException("Key cannot be empty");
        }
        if (!allowReservedKeys && startsWithReservedPrefix(key)) {
            throw new IllegalArgumentException(
                    "Key cannot start with reserved prefix: " + RESERVED_KEY_PREFIX);
        }
    }

    /**
     * Returns true if {@code key} starts with {@link #RESERVED_KEY_PREFIX_CHARS}.
     *
     * @param key the key character array to inspect
     * @return true when {@code key} begins with the reserved prefix
     */
    private static boolean startsWithReservedPrefix(char[] key) {
        if (Objects.isNull(key) || key.length < RESERVED_KEY_PREFIX_CHARS.length) {
            return false;
        }
        for (int i = 0; i < RESERVED_KEY_PREFIX_CHARS.length; i++) {
            if (key[i] != RESERVED_KEY_PREFIX_CHARS[i]) {
                return false;
            }
        }
        return true;
    }

    /**
     * Retrieves a secret from the native credential store using a character array key.
     *
     * @param key the credential identifier character array
     * @return an optional containing the secret character array if found
     * @throws IllegalArgumentException if {@code key} is null or empty, or if key starts with
     *     reserved prefix
     * @throws NativeVaultException if an error occurs while retrieving the secret
     */
    @SuppressWarnings("java:S1181")
    public Optional<char[]> getSecret(char[] key) throws NativeVaultException {
        if (Objects.isNull(key) || key.length == 0) {
            throw new IllegalArgumentException("Key cannot be null or empty");
        }
        checkReservedKey(key);
        ensureUsable();
        try {
            return strategy.retrieve(key);
        } catch (Throwable t) {
            if (t instanceof Error error) {
                throw error;
            }
            if (t instanceof NativeVaultException nativeVaultException) {
                throw nativeVaultException;
            }
            throw new NativeVaultException("Failed to retrieve secret from native store", t);
        }
    }

    /**
     * Deletes a secret from the native credential store using a character array key.
     *
     * @param key the credential identifier character array
     * @return true if the secret was successfully removed, false otherwise
     * @throws IllegalArgumentException if {@code key} is null or empty, or if key starts with
     *     reserved prefix
     * @throws NativeVaultException if an error occurs while removing the secret
     */
    @SuppressWarnings("java:S1181")
    public boolean removeSecret(char[] key) throws NativeVaultException {
        if (Objects.isNull(key) || key.length == 0) {
            throw new IllegalArgumentException("Key cannot be null or empty");
        }
        checkReservedKey(key);
        ensureUsable();
        try {
            return strategy.delete(key);
        } catch (Throwable t) {
            if (t instanceof Error error) {
                throw error;
            }
            if (t instanceof NativeVaultException nativeVaultException) {
                throw nativeVaultException;
            }
            throw new NativeVaultException("Failed to remove secret from native store", t);
        }
    }

    /**
     * Checks if a secret exists in the native credential store using a character array key.
     *
     * @param key the credential identifier character array
     * @return true if the secret exists, false otherwise
     * @throws IllegalArgumentException if {@code key} is null or empty, or if key starts with
     *     reserved prefix
     * @throws NativeVaultException if an error occurs while checking existence
     */
    @SuppressWarnings("java:S1181")
    public boolean hasSecret(char[] key) throws NativeVaultException {
        if (Objects.isNull(key) || key.length == 0) {
            throw new IllegalArgumentException("Key cannot be null or empty");
        }
        checkReservedKey(key);
        ensureUsable();
        try {
            return strategy.exists(key);
        } catch (Throwable t) {
            if (t instanceof Error error) {
                throw error;
            }
            if (t instanceof NativeVaultException nativeVaultException) {
                throw nativeVaultException;
            }
            throw new NativeVaultException("Failed to check secret existence in native store", t);
        }
    }
}
