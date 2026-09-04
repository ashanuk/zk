---
name: mobile-secure-storage
description: >-
  Use this skill when implementing device-bound key storage, credential
  storage, or any code that interacts with Android Keystore or iOS Secure
  Enclave. Covers NFR-2 requirements for hardware-backed secure storage.
---

# Mobile Secure Storage (NFR-2)

This skill covers the implementation of hardware-backed secure storage for
the Prover's private key and signed credential data, as required by NFR-2.

## Platform APIs

| Platform | Hardware | API | Key Storage |
|----------|----------|-----|-------------|
| **Android** | TEE (Trusted Execution Environment) or StrongBox | `android.security.keystore` | Keys never leave the TEE |
| **iOS** | Secure Enclave | `Security.framework` + `CryptoKit` | Keys never leave the Secure Enclave |

## Android Keystore

### Key Generation

```kotlin
val keyGenerator = KeyPairGenerator.getInstance(
    KeyProperties.KEY_ALGORITHM_EC,
    "AndroidKeyStore"
)

val parameterSpec = KeyGenParameterSpec.Builder(
    "device_bound_key",
    KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY
)
    .setDigests(KeyProperties.DIGEST_SHA256)
    .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
    .setUserAuthenticationRequired(true)        // Require biometric/PIN
    .setUserAuthenticationParameters(
        0,                                        // Every use
        KeyProperties.AUTH_BIOMETRIC_STRONG
    )
    .setIsStrongBoxBacked(true)                  // Use StrongBox if available
    .build()

keyGenerator.initialize(parameterSpec)
val keyPair = keyGenerator.generateKeyPair()
```

### Critical Checks

- **Verify hardware backing**: Always check `KeyInfo.getSecurityLevel()` at runtime
  ```kotlin
  val factory = KeyFactory.getInstance(keyPair.private.algorithm, "AndroidKeyStore")
  val keyInfo = factory.getKeySpec(keyPair.private, KeyInfo::class.java)
  require(keyInfo.securityLevel >= KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT)
  ```
- **Handle invalidation**: The key is permanently invalidated if the user
  changes biometrics or removes screen lock. Catch `KeyPermanentlyInvalidatedException`
  and guide the user through re-enrollment.
- **Use StrongBox selectively**: StrongBox provides side-channel resistance but
  may be slower. Use it for the device-bound signing key.

### Credential Storage

Store the signed credential (BBS+ signature + attributes) encrypted:

```kotlin
// Generate a symmetric key in the Keystore for encrypting credential data
val keyGenerator = KeyGenerator.getInstance(
    KeyProperties.KEY_ALGORITHM_AES,
    "AndroidKeyStore"
)
keyGenerator.init(
    KeyGenParameterSpec.Builder("credential_encryption_key",
        KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
        .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
        .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
        .setUserAuthenticationRequired(true)
        .build()
)
val secretKey = keyGenerator.generateKey()
```

## iOS Secure Enclave

### Key Generation

```swift
import CryptoKit

// Generate a P-256 key in the Secure Enclave
let privateKey = try SecureEnclave.P256.Signing.PrivateKey(
    accessControl: SecAccessControlCreateWithFlags(
        nil,
        kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
        [.privateKeyUsage, .biometryAny],
        nil
    )!
)

let publicKey = privateKey.publicKey
```

### Credential Storage (Keychain)

```swift
let credential = // serialized credential bytes
let query: [String: Any] = [
    kSecClass as String: kSecClassGenericPassword,
    kSecAttrService as String: "zk-identity-credential",
    kSecAttrAccount as String: "main_credential",
    kSecValueData as String: credential,
    kSecAttrAccessible as String: kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
    kSecAttrAccessControl as String: SecAccessControlCreateWithFlags(
        nil,
        kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
        .biometryAny,
        nil
    )!
]

SecItemAdd(query as CFDictionary, nil)
```

### Critical Checks

- **Restrict accessibility**: Use `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly`
  to prevent backup/migration of keys to other devices
- **Biometric binding**: Use `.biometryAny` for convenience or `.biometryCurrentSet`
  for stricter security (invalidated when biometrics change)

## Security Rules

1. **Never export private keys** — the device-bound key must never leave the
   hardware security module. All signing operations happen inside the TEE/SE.
2. **Always require authentication** — both platforms must require biometric or
   PIN before any cryptographic operation using the device-bound key.
3. **Test on real hardware** — emulators/simulators may not accurately simulate
   hardware-backed storage. Always test on physical devices.
4. **Handle key loss gracefully** — if the user gets a new device, they must
   re-enroll with the Authority (FR-1). The old credential is useless without
   the old device's key.
