import CryptoKit
import Foundation
import LocalAuthentication

/// The key with which this Mac confirms a login. It is in the Secure Enclave,
/// which only signs after Touch ID has seen a finger. Adding or removing a
/// fingerprint in the system settings makes it useless.
enum TouchID {
    static let kind = "touch_id" // see internal/biometric

    /// Only the Secure Enclave of this Mac can use what is in this file.
    private static let file = FileManager.default.homeDirectoryForCurrentUser
        .appendingPathComponent("Library/Application Support/DualGuard/touchid.key")

    /// Whether the user could use Touch ID right now. A closed lid prevents it.
    static var isAvailable: Bool {
        SecureEnclave.isAvailable && LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
    }

    /// The public key, if there is a key.
    static func publicKey() -> Data? { try? load().publicKey.derRepresentation }

    /// Replaces the key and returns the public one.
    static func create() throws -> Data {
        var error: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                                                           [.privateKeyUsage, .biometryCurrentSet], &error) else {
            throw error!.takeRetainedValue() as Error
        }
        let key = try SecureEnclave.P256.Signing.PrivateKey(accessControl: access)
        try FileManager.default.createDirectory(at: file.deletingLastPathComponent(), withIntermediateDirectories: true)
        try key.dataRepresentation.write(to: file, options: .atomic)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path)
        return key.publicKey.derRepresentation
    }

    /// Asks for the finger. Blocks the thread.
    static func sign(_ message: Data, reason: String) throws -> Data {
        let context = LAContext()
        context.localizedReason = reason
        return try load(context).signature(for: message).derRepresentation
    }

    private static func load(_ context: LAContext? = nil) throws -> SecureEnclave.P256.Signing.PrivateKey {
        try .init(dataRepresentation: Data(contentsOf: file), authenticationContext: context)
    }
}
