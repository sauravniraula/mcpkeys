// Secure Enclave operations used by biometric.rs.
//
// Every function writes to `out` and returns the number of bytes written. A
// negative result means failure, with that many bytes of UTF-8 error message.
import CryptoKit
import Foundation
import LocalAuthentication
import Security

private typealias EnclaveKey = SecureEnclave.P256.KeyAgreement.PrivateKey

private let context = Data("ks-biometric-v1".utf8)
private let publicKeyLength = 65

private struct HelperError: Error {
    let message: String
}

private func respond(
    _ out: UnsafeMutablePointer<UInt8>, _ capacity: Int, _ body: () throws -> Data
) -> Int {
    do {
        let data = try body()
        guard data.count <= capacity else { throw HelperError(message: "output too large") }
        data.copyBytes(to: out, count: data.count)
        return data.count
    } catch {
        let message = Data(describe(error).utf8).prefix(capacity)
        message.copyBytes(to: out, count: message.count)
        return -message.count
    }
}

private func describe(_ error: Error) -> String {
    if let error = error as? HelperError { return error.message }
    let error = error as NSError
    if error.domain == LAErrorDomain {
        switch LAError.Code(rawValue: error.code) {
        case .userCancel, .userFallback, .systemCancel, .appCancel:
            return "Touch ID was cancelled"
        case .biometryLockout:
            return "Touch ID is locked after too many failed attempts"
        default:
            return "Touch ID failed: \(error.localizedDescription)"
        }
    }
    return "Touch ID could not unlock the vault. If your fingerprints changed, "
        + "unlock with your password and enable Touch ID again (\(error.localizedDescription))"
}

private func wrappingKey(
    _ secret: SharedSecret, ephemeral: Data, recipient: Data
) -> SymmetricKey {
    secret.hkdfDerivedSymmetricKey(
        using: SHA256.self, salt: context, sharedInfo: ephemeral + recipient, outputByteCount: 32)
}

@_cdecl("ks_biometric_available")
public func ksBiometricAvailable() -> Bool {
    SecureEnclave.isAvailable
        && LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
}

/// Create a key that never leaves this Mac's Secure Enclave. Returns its opaque handle.
@_cdecl("ks_biometric_create_key")
public func ksBiometricCreateKey(
    _ requireBiometry: Bool, _ out: UnsafeMutablePointer<UInt8>, _ capacity: Int
) -> Int {
    respond(out, capacity) {
        var flags: SecAccessControlCreateFlags = [.privateKeyUsage]
        if requireBiometry { flags.insert(.biometryCurrentSet) }
        guard
            let access = SecAccessControlCreateWithFlags(
                nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, flags, nil)
        else { throw HelperError(message: "failed to create Touch ID access control") }
        return try EnclaveKey(accessControl: access).dataRepresentation
    }
}

@_cdecl("ks_biometric_public_key")
public func ksBiometricPublicKey(
    _ handle: UnsafePointer<UInt8>, _ handleLength: Int,
    _ out: UnsafeMutablePointer<UInt8>, _ capacity: Int
) -> Int {
    respond(out, capacity) {
        let handle = Data(bytes: handle, count: handleLength)
        return try EnclaveKey(dataRepresentation: handle).publicKey.x963Representation
    }
}

/// Encrypt to the enclave key's public half. Does not prompt.
@_cdecl("ks_biometric_seal")
public func ksBiometricSeal(
    _ publicKey: UnsafePointer<UInt8>, _ publicKeyLength: Int,
    _ plaintext: UnsafePointer<UInt8>, _ plaintextLength: Int,
    _ out: UnsafeMutablePointer<UInt8>, _ capacity: Int
) -> Int {
    respond(out, capacity) {
        let recipient = try P256.KeyAgreement.PublicKey(
            x963Representation: Data(bytes: publicKey, count: publicKeyLength))
        let ephemeral = P256.KeyAgreement.PrivateKey()
        let ephemeralPublic = ephemeral.publicKey.x963Representation
        let key = wrappingKey(
            try ephemeral.sharedSecretFromKeyAgreement(with: recipient),
            ephemeral: ephemeralPublic, recipient: recipient.x963Representation)
        let plaintext = Data(bytes: plaintext, count: plaintextLength)
        return ephemeralPublic + (try ChaChaPoly.seal(plaintext, using: key).combined)
    }
}

/// Returns "<program> <state>". The state changes when a fingerprint is added or
/// removed. macOS also gives every bundle its own, so the app and the terminal
/// command see different states for the same fingerprints.
@_cdecl("ks_biometric_fingerprints")
public func ksBiometricFingerprints(
    _ out: UnsafeMutablePointer<UInt8>, _ capacity: Int
) -> Int {
    respond(out, capacity) {
        let authentication = LAContext()
        guard
            authentication.canEvaluatePolicy(
                .deviceOwnerAuthenticationWithBiometrics, error: nil),
            let state = authentication.evaluatedPolicyDomainState
        else { throw HelperError(message: "Touch ID is not available") }
        let program = Bundle.main.bundleIdentifier ?? "command-line"
        return Data("\(program) \(state.base64EncodedString())".utf8)
    }
}

/// Decrypt with the enclave key. Blocks on the Touch ID prompt.
@_cdecl("ks_biometric_open")
public func ksBiometricOpen(
    _ handle: UnsafePointer<UInt8>, _ handleLength: Int,
    _ sealed: UnsafePointer<UInt8>, _ sealedLength: Int,
    _ reason: UnsafePointer<UInt8>, _ reasonLength: Int, _ allowPrompt: Bool,
    _ out: UnsafeMutablePointer<UInt8>, _ capacity: Int
) -> Int {
    respond(out, capacity) {
        let sealed = Data(bytes: sealed, count: sealedLength)
        guard sealed.count > publicKeyLength else {
            throw HelperError(message: "Touch ID data is corrupted")
        }
        let authentication = LAContext()
        authentication.localizedReason = String(
            decoding: UnsafeBufferPointer(start: reason, count: reasonLength), as: UTF8.self)
        authentication.localizedCancelTitle = "Use Password"
        authentication.localizedFallbackTitle = ""
        authentication.interactionNotAllowed = !allowPrompt

        let key = try EnclaveKey(
            dataRepresentation: Data(bytes: handle, count: handleLength),
            authenticationContext: authentication)
        let ephemeral = Data(sealed.prefix(publicKeyLength))
        let secret = try key.sharedSecretFromKeyAgreement(
            with: P256.KeyAgreement.PublicKey(x963Representation: ephemeral))
        let box = try ChaChaPoly.SealedBox(combined: Data(sealed.dropFirst(publicKeyLength)))
        return try ChaChaPoly.open(
            box,
            using: wrappingKey(
                secret, ephemeral: ephemeral, recipient: key.publicKey.x963Representation))
    }
}
