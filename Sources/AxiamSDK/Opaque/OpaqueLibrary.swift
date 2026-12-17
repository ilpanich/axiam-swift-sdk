import Foundation
#if canImport(Glibc)
import Glibc
#elseif canImport(Darwin)
import Darwin
#endif

/// Loads `libaxiam_opaque_ffi` once per process, memoizing failure as well as success.
///
/// Two things can be absent, and both are normal:
///
/// - **The shared library.** A Rust `cdylib` published as a per-platform asset of the AXIAM
///   release, not a SwiftPM package — there is no cross-language registry to put it on.
/// - **The platform's ability to load it at all.** Resolution is `dlopen`, so a sandboxed iOS app
///   that has not embedded the framework simply will not find it.
///
/// Either absence makes ``Opaque/available()`` report `false` rather than throwing, so an
/// application chooses the password path up front instead of discovering the gap mid-login.
/// Memoizing the failure matters as much as memoizing the success: retrying `dlopen` on every
/// login is a per-request filesystem walk for a file that is not going to appear.
enum OpaqueLibrary {

    /// Overrides the search: an absolute path to the shared library. A relative one is refused.
    static let pathEnvironmentVariable = "AXIAM_OPAQUE_LIBRARY"

    /// The memoized outcome of the one `dlopen` attempt, guarded by ``lock``.
    ///
    /// A boxed reference rather than two `static var`s because Swift 6's strict
    /// concurrency checking rejects non-isolated global mutable state outright — and it is
    /// right to. Nothing in the type system was enforcing that every access went through
    /// ``lock``; that was a convention held by two call sites. Moving the storage inside a
    /// box makes the invariant structural: the only mutable state is in here, and the only
    /// code that can reach it is ``load()``, which holds the lock across the whole body.
    ///
    /// `@unchecked Sendable` is the honest annotation. The compiler cannot see that the
    /// lock serialises access, so the guarantee is stated rather than derived — exactly the
    /// situation the attribute exists for.
    private final class Memo: @unchecked Sendable {
        var library: OpaqueNative?
        var attempted = false
    }

    private static let lock = NSLock()
    private static let memo = Memo()

    /// The library, or `nil` when it is not present.
    static func load() -> OpaqueNative? {
        lock.lock()
        defer { lock.unlock() }

        if memo.attempted { return memo.library }
        memo.attempted = true

        for path in candidatePaths() {
            if let native = DynamicOpaqueNative.open(path: path), native.available() {
                memo.library = native
                return memo.library
            }
        }

        return nil
    }

    /// The exact strings ``load()`` may hand to `dlopen`, in order, for this host.
    static func candidatePaths() -> [String] {
        #if canImport(Darwin)
        let platform = LoaderPlatform.darwin
        #else
        let platform = LoaderPlatform.elf
        #endif
        return candidatePaths(
            platform: platform,
            override: ProcessInfo.processInfo.environment[pathEnvironmentVariable],
            sdkDirectory: sdkDirectory(),
            ldLibraryPath: ProcessInfo.processInfo.environment["LD_LIBRARY_PATH"])
    }

    /// The loader rule to apply. Injectable; production passes the host's.
    enum LoaderPlatform {
        /// glibc & co.: the working directory is searched only via an empty or relative
        /// `LD_LIBRARY_PATH` element (or a relative `DT_RUNPATH` of the host binary).
        case elf
        /// dyld: a bare name may resolve from the working directory.
        case darwin
    }

    /// The candidate rule, with the platform injectable (SB-31, audit lead N26).
    ///
    /// The environment variable wins when set — the normal case for a container image carrying
    /// the artifact alongside the application — but only as an absolute path: a relative one
    /// resolves against the working directory, and is refused.
    ///
    /// Without it, ELF platforms keep the bare `libaxiam_opaque_ffi.so`: their loader does not
    /// search the working directory, unless `LD_LIBRARY_PATH` (injected as `ldLibraryPath`, read
    /// at resolution time) has an empty or relative element, which it reads against it; the bare
    /// name is then refused (a relative `DT_RUNPATH` of the host binary is the deployer's to
    /// avoid). On Darwin the only candidate is
    /// `libaxiam_opaque_ffi.dylib` beside the image that holds this SDK (the app's executable,
    /// or the framework it is built into), by absolute path, or nothing: never a bare name,
    /// because dyld's leaf-name search may consult the working directory. An empty list leaves
    /// OPAQUE unavailable with a message naming the variable.
    static func candidatePaths(
        platform: LoaderPlatform, override: String?, sdkDirectory: String?,
        ldLibraryPath: String? = nil
    ) -> [String] {
        if let override, !override.isEmpty {
            return override.hasPrefix("/") ? [override] : []
        }

        switch platform {
        case .elf:
            guard ldLibraryPathIsSafe(ldLibraryPath) else { return [] }
            return ["libaxiam_opaque_ffi.so"]
        case .darwin:
            guard let directory = sdkDirectory, directory.hasPrefix("/") else { return [] }
            let trimmed = directory.hasSuffix("/") ? String(directory.dropLast()) : directory
            return [trimmed + "/libaxiam_opaque_ffi.dylib"]
        }
    }

    /// Whether every element of an `LD_LIBRARY_PATH` value is absolute. An empty element
    /// (`a::b`, a leading or trailing `:`) is read as the working directory and a relative one
    /// resolves against it. Unset or empty has no elements, which is safe.
    static func ldLibraryPathIsSafe(_ value: String?) -> Bool {
        guard let value, !value.isEmpty else { return true }
        return value.split(separator: ":", omittingEmptySubsequences: false).allSatisfy {
            $0.hasPrefix("/")
        }
    }

    /// The absolute directory of the image that holds this SDK (`dladdr` + `realpath`), or `nil`.
    ///
    /// Only Darwin consults it, and only Darwin computes it: Swift's Glibc module does not
    /// export `dladdr`, and on ELF platforms the rule never needs a directory.
    static func sdkDirectory() -> String? {
        #if canImport(Darwin)
        var info = Dl_info()
        guard dladdr(#dsohandle, &info) != 0, let name = info.dli_fname,
              name.pointee == 0x2F,  // "/": a relative name would resolve against the CWD
              let resolved = realpath(name, nil)
        else { return nil }
        defer { free(resolved) }

        let path = String(cString: resolved)
        guard path.hasPrefix("/"), let slash = path.lastIndex(of: "/") else { return nil }
        return slash == path.startIndex ? "/" : String(path[..<slash])
        #else
        return nil
        #endif
    }

    /// The library, or a refusal naming the artifact.
    ///
    /// Never an ``AxiamError/auth(_:)``: absent is a deployment fact, and reporting it as a
    /// credential failure would send a user off to reset a password that works.
    static func require() throws -> OpaqueNative {
        guard let library = load() else {
            throw AxiamError.network(NetworkError(
                "OPAQUE is not available: the shared library `libaxiam_opaque_ffi` could not be "
                + "loaded. Download the asset for your platform from the axiam release page, then "
                + "set \(pathEnvironmentVariable) to its absolute path (on Linux the system "
                + "library path also works unless LD_LIBRARY_PATH has an empty or relative "
                + "element, which is refused: fix it or set the variable; on Apple platforms the only default is the directory "
                + "of the image that holds this SDK)."))
        }
        return library
    }

    /// Installs a binding, bypassing the loader. Test-only.
    static func setForTests(_ stub: OpaqueNative?) {
        lock.lock()
        defer { lock.unlock() }
        memo.library = stub
        memo.attempted = true
    }

    /// Forgets the memoized load. Test-only.
    static func resetForTests() {
        lock.lock()
        defer { lock.unlock() }
        memo.library = nil
        memo.attempted = false
    }
}
