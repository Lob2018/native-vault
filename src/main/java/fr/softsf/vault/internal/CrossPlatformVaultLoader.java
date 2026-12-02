/*
 * NativeVault - Copyright © 2026-present SOFT64.FR Lob2018
 * Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
 * See the full license at: https://github.com/Lob2018/native-vault/blob/main/LICENSE
 */
package fr.softsf.vault.internal;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.invoke.MethodHandle;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;

import org.apache.commons.lang3.StringUtils;

/** Utility loader for native platform functions using the FFM API. */
public final class CrossPlatformVaultLoader {
    private static final Linker LINKER = Linker.nativeLinker();

    /** Private constructor to prevent instantiation. */
    private CrossPlatformVaultLoader() {}

    /**
     * Loads a native function handle from a given library and function name.
     *
     * @param libraryName the library name or path
     * @param functionName the function name
     * @param descriptor the function descriptor
     * @param options the linker options (for example {@code Linker.Option.firstVariadicArg(n)} for
     *     a C variadic function, or {@code Linker.Option.captureCallState("GetLastError")})
     * @return the method handle for the native function
     * @throws IllegalArgumentException if {@code libraryName} or {@code functionName} is blank, or
     *     if {@code descriptor} is null
     * @throws UnsatisfiedLinkError if the native function cannot be found or loaded
     */
    public static MethodHandle loadNativeFunction(
            String libraryName,
            String functionName,
            FunctionDescriptor descriptor,
            Linker.Option... options) {
        if (StringUtils.isBlank(libraryName)) {
            throw new IllegalArgumentException("LibraryName must not be blank");
        }
        if (StringUtils.isBlank(functionName)) {
            throw new IllegalArgumentException("FunctionName must not be blank");
        }
        if (Objects.isNull(descriptor)) {
            throw new IllegalArgumentException("Descriptor cannot be null");
        }
        if (Objects.isNull(options)) {
            throw new IllegalArgumentException("Options cannot be null");
        }
        Optional<MemorySegment> symbol;
        try {
            symbol = resolveSymbolLookup(libraryName).find(functionName);
        } catch (IllegalArgumentException e) {
            // SymbolLookup.libraryLookup throws it when the library cannot be opened
            UnsatisfiedLinkError error =
                    new UnsatisfiedLinkError("Native library not available: " + libraryName);
            error.initCause(e);
            throw error;
        }
        return symbol.map(addr -> LINKER.downcallHandle(addr, descriptor, options))
                .orElseThrow(
                        () ->
                                new UnsatisfiedLinkError(
                                        "Failed to load native function "
                                                + functionName
                                                + " from "
                                                + libraryName));
    }

    /**
     * Resolves and returns the appropriate symbol lookup instance based on the library name.
     *
     * @param libraryName the library name or path
     * @return the resolved symbol lookup
     * @throws IllegalArgumentException if {@code libraryName} is blank
     */
    private static SymbolLookup resolveSymbolLookup(String libraryName) {
        if (StringUtils.isBlank(libraryName)) {
            throw new IllegalArgumentException("LibraryName must not be blank");
        }
        if (libraryName.contains("/")
                || libraryName.endsWith(".so.0")
                || libraryName.toLowerCase(Locale.ROOT).endsWith(".dll")) {
            return SymbolLookup.libraryLookup(libraryName, Arena.global());
        }
        if (libraryName.equalsIgnoreCase("Advapi32") || libraryName.equalsIgnoreCase("Kernel32")) {
            return SymbolLookup.libraryLookup(libraryName + ".dll", Arena.global());
        }
        return LINKER.defaultLookup();
    }
}
