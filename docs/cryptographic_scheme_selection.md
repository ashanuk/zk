Cryptographic Techniques selection for the Zero-Knowledge Identity Verification Engine
Group: Kriptonians

1. Introduction
In this deliverable, we walk through every component, sub components and links in the proposed system and decide the suitable cryptographic techniques to be used in the open design as well as the prototype based selection since we are planning to deliver this as a mobile application for a prototype. Beyond the selection, we also answer questions related to our choices, such as 'Why?', 'With what parameters?', and 'How will it affect?'.
2. Assumptions (Directly copied from the Deliverable 2)
There is a fully trusted authority, which issues digitally signed user identity credentials. 
Every prover holds a unique national identity credential issued and digitally signed by the trusted Authority.
Every prover has access to a personal computing device capable of running the prover application and performing local device-level authentication (ex- biometric/PIN unlock) to bind the device to that person.
Every verifier has access to a computing device capable of running the verifier application.
Loss or theft of the device is reported to a hotline, which the Authority can use to revoke or flag that credential(s).
Prover and Authority should have a secure communication channel (used for enrolment and status sync). For online-interactive verification, Prover and Verifier should have a secure communication channel; The offline-interactive mode explicitly has no channel-level security. Authenticity and integrity depend on the cryptographic proof bundle, while replay resistance depends on the verifier-generated nonce mechanism.
3. Components
We are describing the cryptographic techniques for each component and sub component considering this as an open design without just sticking to one selected implementation platform. Later in section 4, we will describe about what we are going to use in our implementation.
3.1 Authority (Issuer) Backend (As an open design)
3.1.1 Sub-components:
Root/Trust Key Management
Credential Signing Key
Status Signing Key
Public Key Distribution module
3.1.2 Function: 
verifying the Prover's identity against the Authority's own authoritative records before signing, so the signed attributes show the authority’s own source of truth.
generating and safeguarding a root trust anchor key, from which separate operational signing keys are derived or certified
signing the Prover's static attribute set once at enrolment using a dedicated credential-signing key
re-signing a timestamped dynamic status object periodically using a separate status-signing key
publishing its public key(s) so Verifiers can validate proofs without contacting the Authority live.
3.1.3 Requirements: 
Credential authenticity and unforgeability
support for a signature scheme that lets the Prover later disclose only selected attributes (data minimization is enforced downstream, but the signature must permit it).
Note on trusted setup: Some cryptographic techniques need a setup stage, in that stage we generate the public values with secrets. So this setup details has to be destroyed as soon as the setup is done, otherwise, there will be security risk in case of this process being compromised. We analyze that detail also for each scheme here, since in this part, we do that setup.
3.1.4 Candidate cryptographic solutions:
Option
Description
Applicability
Limitations
RSA / ECDSA over the whole attribute blob
A conventional digital signature is applied to the complete attribute set treated as a single message.
Simple and widely supported; suitable when the complete signed data can be revealed to the Verifier.
Does not provide native selective disclosure. The Prover generally has to reveal the entire signed blob, or the Authority must issue separate signatures for separately revealable attributes.
CL Signatures (Camenisch-
Lysyanskaya) [1]
A credential-oriented signature scheme designed to support proofs of possession and selective disclosure of signed attributes.
Suitable for anonymous credential systems requiring selective disclosure.
Strong-RSA-based variants can involve large parameters and less favorable performance for constrained environments; pairing-based variants have different standardization and implementation considerations.
BBS+ Signatures (pairing-based, ex-. over BLS12-381) [2], [3]
A multi-message signature scheme that allows a holder to later generate a proof of possession while selectively revealing attributes from a credential.
Well suited to multi-attribute credentials, selective disclosure, and unlinkable proof generation. Can be considered across different platform targets subject to library and performance support.
Requires pairing-based cryptography and compatible implementations. Integration with additional proof systems, such as general-purpose range proofs, may introduce further linking or interoperability considerations.

All 4 do not need a trusted setup. 
Selection: We can’t select one, because the selection will affect to the other components, so here we just discuss about the available techniques, as a whole package, we will select the techniques in the section 4.
Key architecture note: Rather than a single flat signing key, the Authority separates its keys by role, 
a root/trust anchor key, 
a credential-signing key, 
a status-signing key, 
so that compromise of an operational key (ex- the status-signing key) does not necessarily compromise the other keys. Root key custody is an infrastructure design, not something depend on the implementation platform.
3.2 Prover Device Application (As an open design)
3.2.1 Sub-components:
Encrypted Credential Storage
Device Key Manager
Proof Generation Engine
Selective Disclosure Module
Range Proof Module
Attribute-Linking Mechanism
Holder-Binding / Nonce-Session Binding Module
Transport Module (QR / TLS client)
3.2.2 Function: 
Stores the Authority-signed static attributes and cached status object
holds a device-bound secret gated by biometric/PIN
on request from a Verifier, generates a single proof bundle that
proves possession of a validly-signed(by a trusted authority) credential
proves any numeric predicate over a hidden attribute (ex- age ≥ 18)
ties any numeric-range predicate proof to the same underlying attribute, and for non-numeric conditions (ex- "nationality = Sri Lanka"), proves the condition holds as a cryptographic predicate rather than disclosing the raw attribute value directly, noting that for low-entropy fields, a predicate proof and raw disclosure may still let the Verifier infer the same value indirectly
binds the whole bundle to the Verifier's session, all without revealing the underlying attribute value.
3.2.3 Requirements: 
Data minimization
Holder-binding
replay prevention
usability (proof generation within a few seconds on commodity hardware)
This last requirement is why this component, unlike Section 3.1, is genuinely platform-dependent, and is treated as an open design question below.
Note: Providing a ZK proof even for indirectly exposing non-numeric conditions (ex- "nationality = Sri Lanka"), is worthy to have, since
We use different proofs for same condition each time, so the unlinkability is there in the session.
So proof reusing can’t be happening
Even if we bundle this with other conditions, and the exposing of this one indirectly won’t expose the other conditions
3.3.4 Candidate cryptographic solutions (per sub component):
3.3.4.1 Selective disclosure / signature-possession proof:
Option
Description
Fit
Plain Schnorr/Sigma proofs [4]
Basic proof-of-knowledge protocol proving you know a secret value tied to a public one
One sub-proof per attribute, doesn't scale, ruled out as primary mechanism
CL Signature proofs [1]
Proof of possession over a CL-signed multi-attribute credential
Selective disclosure, but poor mobile performance for Strong-RSA variant
BBS+ proof of knowledge [2], [3]
Proof of possession over a BBS+-signed multi-attribute credential, re-randomized per session
one proof over whole attribute set, actively optimized for mobile

Selection is at the end of this section 3
3.3.4.2 Numeric range predicates:
Option
Description
Fit
zk-SNARKs (Groth16) [5]
General-purpose circuit-based proof system that can express arbitrary predicates, including ranges
Fast verification and compact proofs, but needs a trusted setup and significant circuit engineering, introducing an additional trust assumption that conflicts with the project's goal of minimizing trust assumptions.
Bulletproofs [6]
Non-interactive range proof over a committed value, purpose-built for "value lies in [a,b]" statements
No trusted setup, efficient for small ranges, decent mobile performance

Selection is at the end of this section 3
3.3.4.3 Holder-binding / session (nonce) binding:
Option
Description
Fit
Include nonce as a signed extra attribute
Authority co-signs the session nonce alongside the static attributes
Requires a fresh Authority signature per session, defeats "Authority not involved in verification"
Verifier's nonce incorporated as domain-separated challenge/context data into the Fiat-Shamir transcript of the overall proof bundle, with the device-secret proof of knowledge [4] also bound to that same transcript
Nonce folded into the same challenge computation that produces the whole proof, rather than a separate proof step
Lightweight, binds the relevant proof statements and holder-binding proof to the specific verification session.

3.3.5 Platform dependent selection table
Component
Platform
Selection
Why
Limitations / Restrictions
Selective disclosure / credential proof


Mobile prototype
BBS+ proof of knowledge over BLS12-381
Native multi-attribute selective disclosure; matches the Authority's BBS+ signature; suitable for the privacy-focused mobile prototype
Requires pairing cryptography and specialized libraries; general numeric predicates require an additional compatible proof mechanism
Web / Browser
Merkle-tree selective disclosure with EdDSA/ECDSA-signed claims, or BBS+ via WASM where supported
Browser environments may favor simpler, hash-based constructions; WASM remains available when stronger BBS+ privacy properties are required
Merkle disclosure may reveal selected raw claims unless predicates are pre-derived; BBS+ via WASM increases bundle size and complexity
Desktop
BBS+ proof of knowledge over BLS12-381
Desktop hardware generally has sufficient resources for pairing-based cryptography
Requires specialized cryptographic libraries and careful implementation
Numeric predicates
Mobile prototype
Bulletproof-style range proofs over BLS12-381
Supports proving conditions over numeric attributes without revealing the underlying value
Requires a compatible Bulletproof-style implementation over BLS12-381 and introduces larger proof elements than a Ristretto25519-based implementation.
Web / Browser
Authority-signed attributes for simple predicates; unified ZK framework for arbitrary predicates if required
Avoids combining unrelated BBS+ and Bulletproof groups; browser computation can support WASM-based ZK systems
General-purpose ZK frameworks can increase proving time, bundle size, and implementation complexity
Desktop
Compatible range-proof construction or unified ZK proof system
Desktop hardware can tolerate more computationally expensive proof generation
More complex cryptographic implementation and larger software dependency surface
Holder binding
Mobile
Hardware-protected device secret/key + proof of possession
Android Keystore and iOS platform security can protect non-exportable key material
Hardware-backed protection availability varies by device
Web
WebAuthn/passkey-backed device key where available
Uses browser-supported platform authenticators
Browser/authenticator support and portability may vary
Desktop
TPM-backed key where available
TPM can provide hardware-backed protection similar in purpose to mobile secure hardware
TPM availability and configuration are not guaranteed
Session / nonce binding
Platform independent,  Depend on other selections of cryptographic techniques.
Credential data storage
Mobile
AES-256-GCM encrypted data; encryption key protected by Android Keystore / iOS Keychain
Strong authenticated encryption with platform-supported key protection
Hardware backing is device-dependent; secure storage does not protect against a fully compromised unlocked device
Web
Browser secure storage with non-exportable WebCrypto/WebAuthn keys where possible
Uses browser-native cryptographic capabilities
Browser storage is less consistently hardware-protected than native mobile keystores
Desktop
OS-protected storage with TPM/keychain integration where available
Leverages native operating-system and hardware security services
Protection level varies between operating systems and hardware


Important: Based on the Cryptographic Scheme selections for Mobile platform, there will be an issue. Since the selected schemes are defined in different mathematical groups, there will be different approaches to use them properly. 
Approach
Mechanism
Pros
Cons
Same-group approach
BBS+ and Bulletproof-style range proofs are instantiated over BLS12-381
Avoids cross-group linking; same scalar field/group; simpler cryptographic integration; reduces custom cryptographic glue
Requires Bulletproof-style implementation over BLS12-381; larger proof elements than Ristretto25519
Cross-group linking
BBS+ over BLS12-381 and Bulletproofs over Ristretto25519, connected using a dedicated cross-group equality/linking proof
Can use established implementations for each primitive; potentially smaller/faster Bulletproofs
Requires additional cross-group cryptographic construction; greater implementation and audit complexity. Because of conversation between groups, there is a possibility of data leakage.
Hyperledger AnonCreds
Use Hyperledger AnonCreds as the credential/proof framework
Production-oriented; provides credential and proof infrastructure
Heavy dependency; less control over proof format and serialization; may conflict with lightweight mobile/QR requirements

Selection: Same-group approach, because the approach is lightweight and avoids risks like data leakage.
3.3 Verifier Device Application (As an open design)
3.3.1 Sub-components:
Nonce Manager
Proof Verification Engine
Transport Module (QR / TLS server)
3.3.2 Function: 
Issues a fresh challenge per session
Verifies the incoming proof bundle using the Authority's published public key and the public parameters required by the selected proof, linking, holder-binding, and session-binding mechanisms.
returns only an accept/reject result
it never receives or stores the underlying attribute value.
3.3.3 Requirements: 
Replay prevention
verifier non-retention
the ability to run all checks locally (no live call to the Authority per verification).
3.3.4 Candidate cryptographic solutions:
Sub-component
Options
Selection
Why
Nonce generation
Non-cryptographic RNG vs. CSPRNG
128-bit CSPRNG nonce, single-use, short TTL
Non-cryptographic RNGs are predictable; 128 bits gives negligible collision/guessing probability
Proof verification
Re-derive proof from scratch vs. run the standard BBS+/Bulletproof/linking/holder-binding verification equations
Depend on selection of cryptographic solutions for other components. 

Nonce parameters:
Nonce length:  128 bits minimum
Generation:    OS CSPRNG
Lifetime:      short TTL
Usage:         exactly once
Scope:         verifier/session/context
Storage:       transient only
The Verifier's cryptographic verification requirements are determined by the proof format and cryptographic suite selected for the Prover. A Verifier supporting multiple Prover cryptographic profiles may therefore require multiple verification code paths. 
3.4 Communication Channels
3.4.1 Sub-components:
Enrolment channel (Authority <=> Prover)
Status-sync channel (Authority <=> Prover)
Offline verification channel (Prover <=> Verifier)
Online verification channel (Prover <=> Verifier)
3.4.2 Function: 
Carries signed attributes and status objects from Authority to Prover
carries the nonce/proof exchange between Prover and Verifier, either with no connectivity at all (offline) or over a network (online).
3.4.3 Requirements: 
Confidentiality and integrity are required for enrolment/status synchronization and the online verification path. 
The offline path intentionally provides no channel-level confidentiality or integrity
Instead, authenticity and integrity of the verification result depend on the cryptographic proof bundle, while replay resistance depends on a fresh Verifier-generated nonce being cryptographically bound to the proof and enforced through a single-use nonce lifecycle.
3.4.4 Candidate cryptographic solutions (Platform and component independent):
Channel
Options
Selection
Why
Enrolment and  status sync
TLS 1.2 vs. TLS 1.3 [7]
Enrolment- TLS 1.3 with mutual authentication.
Status synchronization- server-authenticated TLS 1.3.
TLS 1.3 removes legacy weak cipher suites and provides forward secrecy
Online verification
TLS with (static RSA key exchange vs. ECDHE)
TLS 1.3, with ECDHE key exchange using the X25519 group and cipher suites TLS_AES_256_GCM_SHA384 / TLS_CHACHA20_POLY1305_SHA256 [7]
ECDHE gives forward secrecy, note that in TLS 1.3 the key-exchange group (X25519) is negotiated separately from the cipher suite but not bundled into it.
Offline
No viable channel-level cryptography (no connectivity)
No channel-level cryptography, QR transports the nonce and cryptographically protected proof messages as encoded data.
Matches the requirements; the channel itself doesn’t provide confidentiality or integrity

Replay protection, restated precisely: 
Replay protection is provided by a fresh, Verifier-generated nonce that is cryptographically bound into the proof transcript
enforced through a single-use nonce lifecycle at the Verifier
it depend on the combination of freshness, binding, and single-use enforcement together, not on the holder-binding proof alone.
4. Implementation Selection for the Mobile Prototype from above findings
The following selections consider 
implementation feasibility
mobile performance
use of established cryptographic primitive
avoidance of unresolved cross-group cryptographic constructions.
Note: Some of the selections (Platform and component independent) are happened above. So those selections don’t appear below to avoid redundancy.
Component / Sub-component
Mobile Prototype Selection
Selected Method / Parameters
Reason for Selection
Restrictions / Limitations
Credential signing
BBS+ signatures
BBS+ over BLS12-381
Supports multi-attribute credentials and selective disclosure while allowing proof generation without contacting the Authority
Requires pairing-based cryptography and specialized libraries
Selective disclosure / signature-possession proof
BBS+ proof of knowledge
Re-randomized proof generated per verification session
Allows the Prover to demonstrate possession of a valid Authority-issued credential while selectively revealing only required attributes
More complex than conventional digital signatures and dependent on BBS+-compatible cryptographic libraries
Numeric predicate verification
Bulletproof-style range proofs over BLS12-381
Static attributes are signed once and retained in the credential, while dynamic attributes are signed with a validity period. The required numeric predicate is constructed from the signed numeric attribute when needed. The range proof uses the same BLS12-381 group as the BBS+ proof.
Supports proving numeric conditions without revealing the underlying numeric value, while enabling direct integration with the BBS+ proof through the same-group construction.
Requires a compatible Bulletproof-style implementation over BLS12-381 and additional proof generation and verification compared with direct attribute verification.
Holder binding
Device-secret proof of possession
Device secret protected by platform key management, with a commitment to the device secret included as an Authority-signed credential attribute. During verification, the Prover proves knowledge of the corresponding device secret.
Demonstrates possession of the credential by the bound device without exposing the device secret
Protection strength depends on the capabilities of the underlying device hardware
Session / nonce binding
Fiat–Shamir transcript binding
Fresh Verifier nonce of at least 128 bits, generated using an OS CSPRNG and incorporated as domain-separated context into the proof transcript
Cryptographically binds the proof to the specific verification session and prevents replay without involving the Authority
Requires correct nonce lifecycle management and rejection of expired or previously used nonces
Credential storage
Encrypted local storage
AES-256-GCM for credential data
Provides confidentiality and authenticated encryption for locally stored credentials
Does not protect credentials if an attacker fully compromises an unlocked device
Encryption-key protection
Platform-protected key storage
Android Keystore / iOS Keychain, with hardware-backed protection where available
Prevents normal application code from directly exporting sensitive key material
Hardware-backed protection is device-dependent and Android/iOS mechanisms are not identical
Verifier proof verification
Local cryptographic verification
Verify the BBS+ proof, holder-binding proof, nonce/session binding, and any selectively disclosed statements
Allows offline verification without a live call to the Authority
Revocation/status information may become stale unless periodically synchronized










5. Final mobile prototype cryptographic profile

In short,
The mobile prototype uses BBS+ for credential authenticity and selective disclosure together with a Bulletproof-style range-proof construction for numeric predicates. The range proof is implemented over BLS12-381, the same cryptographic group used by BBS+, avoiding the need for a cross-group linking construction.
References
[1] J. Camenisch and A. Lysyanskaya, "A Signature Scheme with Efficient Protocols," in Security in Communication Networks (SCN 2002), LNCS vol. 2576, Springer, 2003, pp. 268–289.
[2] D. Boneh, X. Boyen, and H. Shacham, "Short Group Signatures," in Advances in Cryptology – CRYPTO 2004, LNCS vol. 3152, Springer, 2004, pp. 41–55.
[3] T. Looker, V. Kalos, A. Whitehead, and M. Lodder, “The BBS Signature Scheme,” Internet-Draft draft-irtf-cfrg-bbs-signatures-10, IRTF CFRG, Jan. 2026.
[4] C. P. Schnorr, “Efficient signature generation by smart cards,” Journal of Cryptology, vol. 4, no. 3, pp. 161–174, 1991. 
[5] J. Groth, "On the Size of Pairing-Based Non-interactive Arguments," in Advances in Cryptology – EUROCRYPT 2016, LNCS vol. 9666, Springer, 2016, pp. 305–326.
[6] B. Bünz, J. Bootle, D. Boneh, A. Poelstra, P. Wuille, and G. Maxwell, "Bulletproofs: Short Proofs for Confidential Transactions and More," in 2018 IEEE Symposium on Security and Privacy (SP), San Francisco, CA, USA, 2018, pp. 315–334.
[7] E. Rescorla, "The Transport Layer Security (TLS) Protocol Version 1.3," IETF RFC 8446, Aug. 2018.
