/*
 * NativeVault - Copyright © 2026-present SOFT64.FR Lob2018
 * Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
 * See the full license at: https://github.com/Lob2018/native-vault/blob/main/LICENSE
 */
package fr.softsf.vault;

import java.util.Arrays;
import java.util.Optional;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import fr.softsf.vault.exception.NativeVaultException;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * - Integration tests for NativeVault lifecycle and CRUD operations using char[] buffers
 * exclusively.
 */
class NativeVaultITest {

    private static final char[] SECOND_KEY = appendTwo(NativeVault.getIntegrityTestKey());

    private NativeVault vault;

    /** Sets up the test environment before each test execution. */
    @BeforeEach
    void setUp() throws NativeVaultException {
        vault =
                new NativeVault(
                        new char[] {
                            'f', 'r', '.', 's', 'o', 'f', 't', 's', 'f', '.', 'm', 'y', 'a', 'p',
                            'p'
                        });
        vault.setAllowReservedKeysForTest(true);
        removeIfPresent(NativeVault.getIntegrityTestKey());
        removeIfPresent(SECOND_KEY);
    }

    /** Cleans up the test environment after each test execution. */
    @AfterEach
    void tearDown() throws NativeVaultException {
        if (vault != null) {
            try {
                removeIfPresent(NativeVault.getIntegrityTestKey());
                removeIfPresent(SECOND_KEY);
            } finally {
                vault.setAllowReservedKeysForTest(false);
            }
        }
    }

    /** Appends '2' to a copy of the source char array and wipes the source buffer. */
    private static char[] appendTwo(char[] source) {
        try {
            char[] result = Arrays.copyOf(source, source.length + 1);
            result[source.length] = '2';
            return result;
        } finally {
            Arrays.fill(source, '\0');
        }
    }

    /** Tests storing and retrieving multiple secrets using character array parameters. */
    @Test
    void givenCharArrayKeyAndSecret_whenSetAndGetSecret_thenSecretIsRetrieved()
            throws NativeVaultException {
        char[] primaryKey = NativeVault.getIntegrityTestKey();
        char[] primarySecret = {'s', 'e', 'c', 'r', 'e', 't'};
        char[] secondarySecret = {'s', 'e', 'c', 'o', 'n', 'd'};
        char[] firstRetrieved = null;
        char[] secondRetrieved = null;
        try {
            assertTrue(vault.setSecret(primaryKey, primarySecret));
            assertTrue(vault.setSecret(SECOND_KEY, secondarySecret));

            assertTrue(vault.hasSecret(primaryKey));
            assertTrue(vault.hasSecret(SECOND_KEY));

            Optional<char[]> firstOpt = vault.getSecret(primaryKey);
            Optional<char[]> secondOpt = vault.getSecret(SECOND_KEY);
            assertTrue(firstOpt.isPresent());
            assertTrue(secondOpt.isPresent());
            firstRetrieved = firstOpt.get();
            secondRetrieved = secondOpt.get();
            assertArrayEquals(primarySecret, firstRetrieved);
            assertArrayEquals(secondarySecret, secondRetrieved);
        } finally {
            Arrays.fill(primaryKey, '\0');
            Arrays.fill(primarySecret, '\0');
            Arrays.fill(secondarySecret, '\0');
            if (firstRetrieved != null) {
                Arrays.fill(firstRetrieved, '\0');
            }
            if (secondRetrieved != null) {
                Arrays.fill(secondRetrieved, '\0');
            }
        }
    }

    /** Tests behavior when querying non-existent secrets. */
    @Test
    void givenNonExistentKey_whenGetOrHasSecret_thenEmptyOrFalseIsReturned()
            throws NativeVaultException {
        char[] primaryKey = NativeVault.getIntegrityTestKey();
        try {
            assertFalse(vault.hasSecret(primaryKey));
            assertFalse(vault.hasSecret(SECOND_KEY));

            assertTrue(vault.getSecret(primaryKey).isEmpty());
            assertTrue(vault.getSecret(SECOND_KEY).isEmpty());

            assertFalse(vault.removeSecret(primaryKey));
            assertFalse(vault.removeSecret(SECOND_KEY));
        } finally {
            Arrays.fill(primaryKey, '\0');
        }
    }

    /** Tests removing multiple stored secrets successfully using character array parameters. */
    @Test
    void givenStoredSecret_whenRemoveSecret_thenSecretIsDeleted() throws NativeVaultException {
        char[] primaryKey = NativeVault.getIntegrityTestKey();
        char[] primarySecret = {'s', 'e', 'c', 'r', 'e', 't'};
        char[] secondarySecret = {'s', 'e', 'c', 'o', 'n', 'd'};
        try {
            assertTrue(vault.setSecret(primaryKey, primarySecret));
            assertTrue(vault.setSecret(SECOND_KEY, secondarySecret));
            assertTrue(vault.hasSecret(primaryKey));
            assertTrue(vault.hasSecret(SECOND_KEY));

            assertTrue(vault.removeSecret(primaryKey));
            assertTrue(vault.removeSecret(SECOND_KEY));

            assertFalse(vault.hasSecret(primaryKey));
            assertFalse(vault.hasSecret(SECOND_KEY));
        } finally {
            Arrays.fill(primaryKey, '\0');
            Arrays.fill(primarySecret, '\0');
            Arrays.fill(secondarySecret, '\0');
        }
    }

    /** Tests updating multiple existing secrets successfully using character array parameters. */
    @Test
    void givenExistingSecret_whenUpdateSecret_thenSecretIsUpdated() throws NativeVaultException {
        char[] primaryKey = NativeVault.getIntegrityTestKey();
        char[] primaryInitial = {'i', 'n', 'i', 't'};
        char[] primaryUpdated = {'u', 'p', 'd', 'a', 't', 'e', 'd'};

        char[] secondaryInitial = {'s', 'e', 'c', '_', '1'};
        char[] secondaryUpdated = {'s', 'e', 'c', '_', '2'};

        char[] firstRetrieved = null;
        char[] secondRetrieved = null;
        try {
            assertTrue(vault.setSecret(primaryKey, primaryInitial));
            assertTrue(vault.setSecret(SECOND_KEY, secondaryInitial));

            assertTrue(vault.setSecret(primaryKey, primaryUpdated));
            assertTrue(vault.setSecret(SECOND_KEY, secondaryUpdated));

            Optional<char[]> firstOpt = vault.getSecret(primaryKey);
            Optional<char[]> secondOpt = vault.getSecret(SECOND_KEY);
            assertTrue(firstOpt.isPresent());
            assertTrue(secondOpt.isPresent());
            firstRetrieved = firstOpt.get();
            secondRetrieved = secondOpt.get();
            assertArrayEquals(primaryUpdated, firstRetrieved);
            assertArrayEquals(secondaryUpdated, secondRetrieved);
        } finally {
            Arrays.fill(primaryKey, '\0');
            Arrays.fill(primaryInitial, '\0');
            Arrays.fill(primaryUpdated, '\0');
            Arrays.fill(secondaryInitial, '\0');
            Arrays.fill(secondaryUpdated, '\0');
            if (firstRetrieved != null) {
                Arrays.fill(firstRetrieved, '\0');
            }
            if (secondRetrieved != null) {
                Arrays.fill(secondRetrieved, '\0');
            }
        }
    }

    /** Tests invalid character array inputs throwing IllegalArgumentException. */
    @Test
    void givenNullOrEmptyCharArrayInputs_whenMethodsCalled_thenIllegalArgumentExceptionIsThrown() {
        char[] emptyArray = new char[0];
        assertThrows(
                IllegalArgumentException.class,
                () -> vault.setSecret(emptyArray, new char[] {'s'}));
        assertThrows(IllegalArgumentException.class, () -> vault.setSecret(new char[] {'k'}, null));
        assertThrows(IllegalArgumentException.class, () -> vault.getSecret(emptyArray));
        assertThrows(IllegalArgumentException.class, () -> vault.removeSecret(null));
        assertThrows(IllegalArgumentException.class, () -> vault.hasSecret(emptyArray));
    }

    /**
     * - Tests that a key exceeding maximum allowed length throws NativeVaultException encapsulating
     * - IllegalArgumentException.
     */
    @Test
    void givenTooLongKey_whenSetSecret_thenIllegalArgumentExceptionIsThrown() {
        char[] longKey = new char[257];
        Arrays.fill(longKey, 'a');
        try {
            NativeVaultException ex =
                    assertThrows(
                            NativeVaultException.class,
                            () -> vault.setSecret(longKey, new char[] {'s'}));
            assertInstanceOf(IllegalArgumentException.class, ex.getCause());
        } finally {
            Arrays.fill(longKey, '\0');
        }
    }

    /**
     * - Tests that a secret exceeding platform maximum allowed size throws NativeVaultException -
     * encapsulating IllegalArgumentException.
     */
    @Test
    void givenTooLargeSecret_whenSetSecret_thenIllegalArgumentExceptionIsThrown() {
        char[] normalKey = {'k', 'e', 'y'};
        int size = System.getProperty("os.name").toLowerCase().contains("win") ? 3000 : 70000;
        char[] hugeSecret = new char[size];
        Arrays.fill(hugeSecret, 's');
        try {
            NativeVaultException ex =
                    assertThrows(
                            NativeVaultException.class,
                            () -> vault.setSecret(normalKey, hugeSecret));
            assertInstanceOf(IllegalArgumentException.class, ex.getCause());
        } finally {
            Arrays.fill(normalKey, '\0');
            Arrays.fill(hugeSecret, '\0');
        }
    }

    /** Removes a key if present while wiping the temporary buffer. */
    private void removeIfPresent(char[] sourceKey) throws NativeVaultException {
        char[] key = Arrays.copyOf(sourceKey, sourceKey.length);
        try {
            if (vault.hasSecret(key)) {
                vault.removeSecret(key);
            }
        } finally {
            Arrays.fill(key, '\0');
        }
    }

    /** Tests that single or middle NUL characters in namespace, key, or secret are rejected. */
    @Test
    void givenNulInNamespaceKeyOrSecret_whenUsed_thenThrowException() {
        char[] singleNul = {'\0'};
        char[] middleNul = {'a', '\0', 'b'};
        char[] validKey = {'k', 'e', 'y'};
        char[] validSecret = {'s', 'e', 'c'};

        try {
            NativeVaultException nsSingleEx =
                    assertThrows(NativeVaultException.class, () -> new NativeVault(singleNul));
            NativeVaultException nsSingleInner =
                    assertInstanceOf(NativeVaultException.class, nsSingleEx.getCause());
            assertInstanceOf(IllegalArgumentException.class, nsSingleInner.getCause());

            NativeVaultException nsMiddleEx =
                    assertThrows(NativeVaultException.class, () -> new NativeVault(middleNul));
            NativeVaultException nsMiddleInner =
                    assertInstanceOf(NativeVaultException.class, nsMiddleEx.getCause());
            assertInstanceOf(IllegalArgumentException.class, nsMiddleInner.getCause());

            NativeVaultException keySingleEx =
                    assertThrows(
                            NativeVaultException.class,
                            () -> vault.setSecret(singleNul, validSecret));
            assertInstanceOf(IllegalArgumentException.class, keySingleEx.getCause());

            NativeVaultException keyMiddleEx =
                    assertThrows(
                            NativeVaultException.class,
                            () -> vault.setSecret(middleNul, validSecret));
            assertInstanceOf(IllegalArgumentException.class, keyMiddleEx.getCause());

            NativeVaultException secretSingleEx =
                    assertThrows(
                            NativeVaultException.class, () -> vault.setSecret(validKey, singleNul));
            assertInstanceOf(IllegalArgumentException.class, secretSingleEx.getCause());

            NativeVaultException secretMiddleEx =
                    assertThrows(
                            NativeVaultException.class, () -> vault.setSecret(validKey, middleNul));
            assertInstanceOf(IllegalArgumentException.class, secretMiddleEx.getCause());
        } finally {
            Arrays.fill(singleNul, '\0');
            Arrays.fill(middleNul, '\0');
            Arrays.fill(validKey, '\0');
            Arrays.fill(validSecret, '\0');
        }
    }
}
