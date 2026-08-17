// SPDX-License-Identifier: Apache-2.0
//
//  SecureEnclaveSigner.swift
//  TainlockDetect
//
//  Hardware-rooted signing for the audit chain head. On devices with a Secure
//  Enclave the signing key is GENERATED INSIDE the Enclave and never exists in
//  process memory — what we persist (in the Keychain) is an enclave-encrypted
//  key blob that is useless on any other device. Off-device (simulator, older
//  hardware, some Macs) we degrade to the software Ed25519 path, and the
//  evidence packet says so.
//
//  HONEST LIMITS:
//   • Hardware signing makes key EXTRACTION much harder and binds signatures to
//     this device. It does NOT make the log tamper-proof: an attacker with code
//     execution can still ask the Enclave to sign whatever chain head they just
//     forged. The Enclave authenticates the device, not the history.
//   • The fallback is silent by design (availability over hard failure), so a
//     verifier MUST check the packet's `signingBackend` field. But that field —
//     like the embedded public key — is self-asserted: it makes an HONEST
//     exporter's downgrade visible, and constrains a forger only once the
//     verifier pins the public key against an out-of-band record (see
//     `EvidencePacket.hasValidHeadSignature(trustedPublicKey:expectedBackend:)`).
//   • The external anchor remains the only defense against a full forward
//     rewrite. See SecureAuditLog.swift.
//

import Foundation
import CryptoKit
#if canImport(Security)
import Security
#endif

// MARK: - Signer abstraction

/// Which cryptographic backend produced a signature. Recorded in every
/// evidence packet so a verifier can (a) pick the right verification
/// algorithm and (b) notice a hardware→software downgrade.
public enum SigningBackend: String, Sendable, Codable {
    /// ECDSA P-256 with the private key held inside the Secure Enclave.
    /// Signatures are DER-encoded; the public key is X9.63-encoded.
    case secureEnclave = "secure-enclave-p256"
    /// Ed25519 with the private key in process memory. Signatures and the
    /// public key use the raw representation.
    case software = "software-ed25519"

    /// Deterministic, offline signature check for this backend. Runs anywhere
    /// CryptoKit does — a verifier does not need the signing device.
    /// Returns `false` (never throws) on malformed keys or signatures.
    public func isValidSignature(_ signature: Data, for data: Data, publicKey: Data) -> Bool {
        switch self {
        case .secureEnclave:
            guard let key = try? P256.Signing.PublicKey(x963Representation: publicKey),
                  let sig = try? P256.Signing.ECDSASignature(derRepresentation: signature)
            else { return false }
            return key.isValidSignature(sig, for: data)
        case .software:
            guard let key = try? Curve25519.Signing.PublicKey(rawRepresentation: publicKey)
            else { return false }
            return key.isValidSignature(signature, for: data)
        }
    }
}

/// Signs the audit-chain head for `SecureAuditLog/exportEvidence()`.
///
/// Guarantees: a stable public key and backend identifier alongside each
/// signature, so packets are independently verifiable offline.
/// Does NOT guarantee: anything about what gets signed — a signer attests
/// that the head existed on this key's device, not that the chain is honest.
public protocol AuditSigner: Sendable {
    /// The backend a verifier must use to check this signer's output.
    var backend: SigningBackend { get }
    /// The encoded verification key (X9.63 for P-256, raw for Ed25519).
    var publicKey: Data { get }
    /// Sign `data`. Throws rather than returning a bogus signature — export
    /// fails loudly instead of shipping an unsigned-but-plausible packet.
    func signature(for data: Data) throws -> Data
}

/// Errors from constructing or persisting a hardware-backed signer.
public enum AuditSigningError: Error, Sendable, Equatable {
    /// No Secure Enclave on this device (simulator, older hardware).
    case enclaveUnavailable
    /// The Keychain refused to load or store the enclave key blob.
    case keychain(OSStatus)
}

// MARK: - Software fallback (Ed25519, in-memory key)

/// The pre-existing software signing path, now behind ``AuditSigner``.
///
/// Guarantees: valid Ed25519 signatures over whatever it is handed.
/// Does NOT guarantee: key secrecy against code execution — the private key
/// lives in process memory and is exactly as extractable as any other Swift
/// value. Prefer ``SecureEnclaveSigner`` wherever the hardware exists.
public struct SoftwareSigner: AuditSigner {
    private let key: Curve25519.Signing.PrivateKey

    /// Wrap an existing key (e.g. one restored from your own storage), or
    /// omit it to generate a fresh one for this process.
    public init(key: Curve25519.Signing.PrivateKey = Curve25519.Signing.PrivateKey()) {
        self.key = key
    }

    public var backend: SigningBackend { .software }
    public var publicKey: Data { key.publicKey.rawRepresentation }

    public func signature(for data: Data) throws -> Data {
        try key.signature(for: data)
    }
}

// MARK: - Secure Enclave signer (hardware-rooted)

#if canImport(CryptoKit) && canImport(Security)

/// ECDSA P-256 signer whose private key is generated inside the Secure
/// Enclave and never leaves it.
///
/// Guarantees: the private key cannot be extracted from a memory dump, a
/// backup, or the Keychain — the persisted blob only decrypts inside this
/// device's Enclave. To a verifier who has pinned this signer's public key
/// out-of-band, a valid signature therefore proves the head was signed on
/// this device.
/// Does NOT guarantee: tamper-proof logging, and nothing at all to a verifier
/// who trusts the packet's own embedded key — key storage is not provable
/// from a bare ECDSA signature. Code execution on the device can also still
/// request signatures over forged content; the Enclave binds identity, not
/// intent. Pair with the external anchor for rewrite detection.
public struct SecureEnclaveSigner: AuditSigner {
    /// Where the enclave-encrypted key blob lives between launches.
    public enum KeyPersistence: Sendable {
        /// Store the blob as a Keychain generic-password item under this
        /// service tag (this-device-only; it cannot migrate anyway).
        case keychain(tag: String)
        /// Keep the key for this instance's lifetime only. For tests and
        /// short-lived evidence sessions.
        case ephemeral
    }

    /// Runtime gate: `true` only on hardware with a physical Secure Enclave.
    /// Always check (or use ``AuditSigners/preferred(keychainTag:)``) before constructing.
    ///
    /// Simulators are excluded deliberately, at compile time. Modern
    /// simulator runtimes have been OBSERVED to emulate the Enclave in
    /// software and report `SecureEnclave.isAvailable == true` — behavior
    /// Apple does not document anywhere (the oft-cited Xcode 15 release
    /// notes do not mention it; see PLATFORM_ASSUMPTIONS.md §8), so this
    /// gate refuses to trust `isAvailable` there in EITHER direction: a
    /// software-emulated key labeled `secure-enclave-p256` would be a false
    /// evidence claim. `targetEnvironment(simulator)` is a compiler fact,
    /// not a platform behavior — the exclusion holds whatever the simulator
    /// reports.
    public static var isSupported: Bool {
        #if targetEnvironment(simulator)
        return false
        #else
        return SecureEnclave.isAvailable
        #endif
    }

    // The enclave-encrypted key representation. Not a secret in the usual
    // sense — it is undecryptable off this device — but treated as one anyway.
    private let keyBlob: Data
    public let publicKey: Data
    public var backend: SigningBackend { .secureEnclave }

    /// Load the persisted key for `persistence`, creating (and persisting) a
    /// fresh Enclave key if none exists or the stored blob no longer decrypts
    /// (e.g. after a device restore — old exports still verify against the
    /// old public key they embed).
    ///
    /// - Throws: ``AuditSigningError/enclaveUnavailable`` off-device;
    ///   ``AuditSigningError/keychain(_:)`` or a CryptoKit error if the
    ///   Enclave/Keychain refuse. Callers wanting silent degradation should
    ///   use ``AuditSigners/preferred(keychainTag:)`` instead of catching this themselves.
    ///
    /// Note for macOS: the data-protection Keychain needs a code-signed
    /// process with an application identifier. Unsigned hosts (CLI tools,
    /// `swift test`) get `keychain(errSecMissingEntitlement)` here and the
    /// software fallback from ``AuditSigners/preferred(keychainTag:)`` — use
    /// ``KeyPersistence/ephemeral`` where a session-scoped key is enough.
    public init(persistence: KeyPersistence = .keychain(tag: SecureEnclaveSigner.defaultKeychainTag)) throws {
        guard Self.isSupported else { throw AuditSigningError.enclaveUnavailable }
        let key: SecureEnclave.P256.Signing.PrivateKey
        switch persistence {
        case .ephemeral:
            key = try SecureEnclave.P256.Signing.PrivateKey()
        case .keychain(let tag):
            key = try Self.loadOrCreateKey(service: tag)
        }
        keyBlob = key.dataRepresentation
        publicKey = key.publicKey.x963Representation
    }

    /// Default Keychain service tag. Override per app if you run multiple
    /// independent audit logs.
    public static let defaultKeychainTag = "tainlock.audit.head-signing-key"

    public func signature(for data: Data) throws -> Data {
        // Rebuilding the key handle from the blob per call keeps this struct
        // Sendable under strict concurrency; head signing happens once per
        // export, so the extra Enclave round-trip is noise.
        let key = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: keyBlob)
        return try key.signature(for: data).derRepresentation
    }

    // MARK: Keychain persistence

    /// Fetch-or-mint with first-writer-wins semantics: a fresh key is ADDED
    /// (never delete-then-add), and losing an add race means adopting the
    /// winner's key — so two concurrent inits on one tag, in this process or
    /// an app-group sibling, converge on a single persisted key instead of
    /// one of them signing with a key the Keychain no longer holds. Narrow
    /// documented exception: the corrupt-blob recovery below must delete
    /// before re-minting, so two PROCESSES racing that rare path can clobber
    /// each other once (the loser signs with an unpersisted key until its
    /// next launch re-converges). In-process, the `AuditSigners` cache makes
    /// the race unreachable.
    private static func loadOrCreateKey(service: String) throws -> SecureEnclave.P256.Signing.PrivateKey {
        if let blob = try KeychainKeyStore.load(service: service, account: KeychainKeyStore.enclaveAccount) {
            if let restored = try? SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: blob) {
                return restored
            }
            // Corrupt or foreign blob (e.g. survived a device restore): clear
            // it and mint a replacement. Old exports still verify against the
            // old public key they embed.
            KeychainKeyStore.delete(service: service, account: KeychainKeyStore.enclaveAccount)
        }
        let minted = try SecureEnclave.P256.Signing.PrivateKey()
        do {
            try KeychainKeyStore.add(minted.dataRepresentation, service: service,
                                     account: KeychainKeyStore.enclaveAccount)
            return minted
        } catch AuditSigningError.keychain(let status) where status == errSecDuplicateItem {
            // Lost the create race — adopt the winner so enrollment and
            // signing agree on one key.
            if let blob = try KeychainKeyStore.load(service: service, account: KeychainKeyStore.enclaveAccount),
               let winner = try? SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: blob) {
                return winner
            }
            throw AuditSigningError.keychain(status)
        }
    }

    /// Drop every key persisted under `service` (Enclave blob and software
    /// fallback alike); the next init with that tag mints fresh. Internal —
    /// tests clean up after themselves.
    static func removePersistedKey(service: String) {
        KeychainKeyStore.delete(service: service, account: KeychainKeyStore.enclaveAccount)
        KeychainKeyStore.delete(service: service, account: KeychainKeyStore.softwareAccount)
    }
}

/// Keychain plumbing shared by the Enclave blob and the persisted software
/// key. Generic-password items, data-protection keychain, this-device-only:
/// the Enclave blob is undecryptable elsewhere anyway, and a migrated
/// software key would silently break the device-binding story.
/// Internal (not private) so the accessibility-class choice is pinnable by a
/// test — see ``accessibility``.
enum KeychainKeyStore {
    static let enclaveAccount = "secure-enclave-key-blob"
    static let softwareAccount = "software-ed25519-key"

    /// The accessibility class every persisted signing-key item carries:
    /// `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`, chosen to match
    /// the states `guardAction` actually runs in.
    ///
    /// - `AfterFirstUnlock`, not `WhenUnlocked`: gate decisions (and audit
    ///   appends) legitimately happen while the device is LOCKED — background
    ///   App Intents, Siri from the lock screen — and the audit chain's own
    ///   files use the matching class-C protection
    ///   (`.completeUntilFirstUserAuthentication`, see `AuditChainStore`). A
    ///   `WhenUnlocked` key would make evidence export fail in exactly the
    ///   states the evidence covers.
    /// - Not `Always`-style relaxation: before FIRST unlock the item is
    ///   deliberately unreachable — `AuditSigners.preferred()` then degrades
    ///   to a per-process software key, which the evidence packet reports
    ///   honestly (`signingBackend`), and pinned verification fails closed.
    /// - `ThisDeviceOnly`: the Enclave blob cannot decrypt elsewhere anyway,
    ///   and a software key migrating to another device via backup would
    ///   silently break the device-binding story the packet asserts.
    ///
    /// Computed (not stored) because `CFString` is not `Sendable`; the
    /// framework constant itself is immutable.
    static var accessibility: CFString { kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly }

    private static func baseQuery(service: String, account: String) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecUseDataProtectionKeychain as String: true,
        ]
    }

    static func load(service: String, account: String) throws -> Data? {
        var query = baseQuery(service: service, account: account)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        switch status {
        case errSecSuccess: return item as? Data
        case errSecItemNotFound: return nil
        default: throw AuditSigningError.keychain(status)
        }
    }

    /// Add-only on purpose: a concurrent creator surfaces as
    /// `errSecDuplicateItem` for the caller to resolve by adopting the
    /// stored item, instead of being silently clobbered by delete-then-add.
    static func add(_ data: Data, service: String, account: String) throws {
        var add = baseQuery(service: service, account: account)
        add[kSecValueData as String] = data
        add[kSecAttrAccessible as String] = accessibility
        let status = SecItemAdd(add as CFDictionary, nil)
        guard status == errSecSuccess else { throw AuditSigningError.keychain(status) }
    }

    static func delete(service: String, account: String) {
        SecItemDelete(baseQuery(service: service, account: account) as CFDictionary)
    }
}

#endif  // canImport(CryptoKit) && canImport(Security)

// MARK: - Backend selection

/// Factory for the strongest STABLE signer this device supports.
public enum AuditSigners {
    /// The signer for `keychainTag`, cached per tag for the life of the
    /// process. Resolution order: Secure Enclave (hardware) → software
    /// Ed25519 persisted in the Keychain under the same tag → a per-process
    /// software key where the Keychain refuses (unsigned CLI hosts,
    /// pre-first-unlock launches). Never fails; the chosen backend is
    /// recorded in every evidence packet, so an honest export's downgrade is
    /// visible to verifiers. (A verifier who must also rule out forgery pins
    /// the public key — see the file header.)
    ///
    /// Stability is the point: enrollment pins `publicKey`, so `preferred()`
    /// at enroll time and at export time MUST return the same key. The cache
    /// guarantees that within a process on every path; Keychain persistence
    /// extends it across launches on both the Enclave and software tiers.
    /// Only the last-resort tier — Keychain unavailable, or misbehaving in a
    /// way that also defeats race adoption — loses the key on relaunch,
    /// after which packets honestly fail pinned verification until
    /// re-enrollment.
    /// The persisted software key is app-extractable (that is what the
    /// software tier means); the Enclave path never persists a private key.
    ///
    /// - Parameter keychainTag: Keychain service tag for the persisted key;
    ///   defaults to ``SecureEnclaveSigner/defaultKeychainTag``. Pass a
    ///   distinct tag per independent audit log.
    public static func preferred(keychainTag: String? = nil) -> any AuditSigner {
        #if canImport(CryptoKit) && canImport(Security)
        let tag = keychainTag ?? SecureEnclaveSigner.defaultKeychainTag
        #else
        let tag = keychainTag ?? "tainlock.audit.head-signing-key"
        #endif
        return cache.signer(for: tag, make: { makeSigner(tag: tag) })
    }

    /// Drop the cached signer for a tag. Internal — lets tests that also
    /// remove the persisted key start the next `preferred()` call cold.
    static func forgetCached(keychainTag: String) {
        cache.forget(keychainTag)
    }

    private static func makeSigner(tag: String) -> any AuditSigner {
        #if canImport(CryptoKit) && canImport(Security)
        if SecureEnclaveSigner.isSupported,
           let signer = try? SecureEnclaveSigner(persistence: .keychain(tag: tag)) {
            return signer
        }
        #endif
        return softwareTierSigner(tag: tag)
    }

    /// The software tier below the Enclave: an Ed25519 key persisted in the
    /// Keychain under `tag` so it survives relaunch, with the same
    /// first-writer-wins race handling as the Enclave blob; where the
    /// Keychain refuses (unentitled host, pre-first-unlock launch), a
    /// per-process key. Never fails. Internal (not private) so
    /// ``FailoverSigner``'s ready-made construction can build its fallback
    /// from the SAME tier — a failover key that differs from the one
    /// `preferred()` would degrade to on relaunch would fragment the
    /// evidence stream across two software keys.
    static func softwareTierSigner(tag: String) -> SoftwareSigner {
        #if canImport(CryptoKit) && canImport(Security)
        if let raw = try? KeychainKeyStore.load(service: tag, account: KeychainKeyStore.softwareAccount) {
            if let restored = try? Curve25519.Signing.PrivateKey(rawRepresentation: raw) {
                return SoftwareSigner(key: restored)
            }
            // Corrupt item (truncated/foreign bytes): clear it so the mint
            // below can PERSIST its replacement — the same recovery the
            // Enclave path applies. Without the delete, `add` hits
            // errSecDuplicateItem against the corrupt item forever and every
            // launch silently signs with a fresh per-process key,
            // fragmenting the evidence stream with no event anywhere.
            KeychainKeyStore.delete(service: tag, account: KeychainKeyStore.softwareAccount)
        }
        let minted = Curve25519.Signing.PrivateKey()
        do {
            try KeychainKeyStore.add(minted.rawRepresentation, service: tag,
                                     account: KeychainKeyStore.softwareAccount)
        } catch AuditSigningError.keychain(let status) where status == errSecDuplicateItem {
            if let raw = try? KeychainKeyStore.load(service: tag, account: KeychainKeyStore.softwareAccount) {
                if let winner = try? Curve25519.Signing.PrivateKey(rawRepresentation: raw) {
                    return SoftwareSigner(key: winner)
                }
                // The winner's item is itself corrupt: clear it and retry the
                // add ONCE so the minted key persists. A second loss means the
                // Keychain is misbehaving beyond recovery — fall through to
                // the documented per-process key.
                KeychainKeyStore.delete(service: tag, account: KeychainKeyStore.softwareAccount)
                try? KeychainKeyStore.add(minted.rawRepresentation, service: tag,
                                          account: KeychainKeyStore.softwareAccount)
            }
        } catch {
            // Keychain unavailable (unentitled host, locked device): last
            // resort — a per-process key, as documented above.
        }
        return SoftwareSigner(key: minted)
        #else
        return SoftwareSigner()
        #endif
    }

    /// One signer per tag for the process lifetime, so repeated `preferred()`
    /// calls (enroll in one place, configure the log in another) can never
    /// disagree on the key — even on the last-resort tier with no Keychain.
    ///
    /// `@unchecked Sendable` is justified as in `CanaryRegistry`: the only
    /// mutable state, `signers`, is accessed exclusively under `lock`, and
    /// the stored values are themselves Sendable (`any AuditSigner`).
    private final class Cache: @unchecked Sendable {
        private let lock = NSLock()
        private var signers: [String: any AuditSigner] = [:]

        func signer(for tag: String, make: () -> any AuditSigner) -> any AuditSigner {
            lock.lock(); defer { lock.unlock() }
            if let cached = signers[tag] { return cached }
            let made = make()
            signers[tag] = made
            return made
        }

        func forget(_ tag: String) {
            lock.lock(); defer { lock.unlock() }
            signers[tag] = nil
        }
    }

    private static let cache = Cache()
}

// MARK: - Device integrity attestation (optional, best-effort)

/// A hardware-attested statement about app/device integrity, attached to an
/// evidence packet when a ``DeviceIntegrityAttesting`` hook is configured.
/// Tainlock treats the payload as opaque — verification happens server-side
/// against Apple (App Attest / DeviceCheck), which Tainlock does not implement.
public struct DeviceIntegrityAssertion: Sendable, Codable, Equatable {
    /// What the payload is, e.g. `"app-attest-assertion"`. Free-form; agree
    /// on values with whatever backend verifies them.
    public let format: String
    /// The opaque attestation bytes (e.g. the App Attest assertion object).
    public let payload: Data
    /// When the implementer obtained the assertion.
    public let issuedAt: Date

    public init(format: String, payload: Data, issuedAt: Date) {
        self.format = format
        self.payload = payload
        self.issuedAt = issuedAt
    }
}

/// Optional hook for attaching an App Attest / DeviceCheck assertion over the
/// chain head to an exported evidence packet.
///
/// STRICTLY best-effort: attestation needs a network and an Apple-verifying
/// backend, either of which can be absent, slow, or down. Implementations
/// must return `nil` on any failure — never throw, never hang. The export
/// path additionally races the call against a deadline, and logging/signing
/// never touch this hook at all, so its absence or failure costs nothing.
public protocol DeviceIntegrityAttesting: Sendable {
    /// Produce an assertion covering `chainHead` (the UTF-8 bytes of the head
    /// hash), or `nil` if attestation is unavailable right now.
    func attest(chainHead: Data) async -> DeviceIntegrityAssertion?
}

/// The shipped default: attests nothing, costs nothing. Exists so config code
/// can say explicitly "no attestation" rather than relying on an absent hook.
public struct NoDeviceIntegrityAttestation: DeviceIntegrityAttesting {
    public init() {}
    /// Deliberately `nil`: the no-op default meaning "no attestation
    /// available" — not an error, and never a failure path.
    public func attest(chainHead: Data) async -> DeviceIntegrityAssertion? { nil }
}
