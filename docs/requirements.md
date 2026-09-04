# Requirements Study on Conventional (Manual) Identity & Credential Verification Systems

**Group**: Kriptonians  
**Project**: Zero-Knowledge Identity Verification Engine

---

## Real World Manual Process

Currently, when a person needs to prove something like age, income, identity to a third party when renting an apartment, buying alcohol, opening a bank account like situations, the standard manual process can be shown as follows:

1. The individual physically presents an original or certified document (ID card, bank statement, payslip) issued by a trusted authority (government, employer, bank).
2. The verifier (landlord, cashier, bank clerk) visually inspects the document, checks it against known security features (stamp, photo match) or an official database, and manually confirms the required attribute.
3. The verifier often retains a copy of the full document for their own records (compliance, audit trail), even though they only needed one fact from it (e.g. "born before 2005").

As of this, we can see that at least two parties are required to be in the process (theoretically):
1. **Prover**
2. **Verifier**

In addition to that, in practice we have another requirement of having:
3. **Authority**

In manual methods, this authority is "Trusted" in-built. Trust level may vary, but again in the manual process, we are fully trusting the authority. That's why, in every case, if the authorized docs are there (not talking about the forged ones), people will take it as trusted.

---

## Security Requirements and Objectives Identified

| Requirement | Description | In Real World |
|------------|-------------|---------------|
| **Data minimization** | The verifier should only learn the specific fact needed (e.g. "over 21"), not the full document. | This is violated constantly — showing an ID reveals name, address, exact birthdate, ID number. |
| **Holder-binding / Ownership check** | The document must actually belong to the person presenting it, not just be a genuine document. | This is checked through photo match on the ID, signature comparison, or someone (authorized person) visually confirming the person in front of them matches the photo. A stolen or borrowed but genuine ID can still pass an authenticity check, so this needs to be verified separately. |
| **Authenticity** | The document must be provably issued by a legitimate authority and not forged or altered. | Physical security features (watermarks, signatures, stamps) serve this role today. |
| **Freshness / Validity** | The credential must still be valid at time of verification (not expired, not revoked). | Manual checks rely on visible expiry dates. Revocation is much harder to check in person. |
| **Non-repudiation** | The issuer cannot later deny having issued the credential, and the credential cannot be forged after the fact. | Needed for legal/compliance trust in the attestation. |
| **Verifier accountability / non-retention risk** | The verifying party should not be forced to store sensitive data it doesn't need, since stored copies become a liability. | This is the actual root cause of the identity theft risk being addressed. Sometimes we keep copies of entire document for auditing even though all of those data is not necessary to be kept. |
| **Replay prevention** | A proof or badge shown once should not be reusable by someone else who copies or intercepts it. | A photocopy of an ID or a payslip can sometimes be reused elsewhere since there is no built-in mechanism stopping reuse. |
| **Unlinkability across verifications** | Ideally, two different verifiers checking the same person shouldn't be able to build a combined profile just from the proof presented. | Manual paper based checks partially achieve this attribute by accident (no digital trail will be created), but digital equivalents often fail here. |
| **Usability / Low friction** | The proof process must be fast enough for real world uses. | Manually need to go through the docs and the time may vary based on the facts. |
| **Trusted issuance chain** | There must be a small number of authorities whom verifiers are willing to trust by default (government, banks, employers). Without this, the entire scheme collapses. | So all the data we collect needs to be certified by an authority, that's why we check for purple stamps sometimes. |

---

## Example: Bank KYC (Know Your Customer) Onboarding [1]

KYC is the process banks, payment companies, investment platforms, and crypto exchanges use to confirm that the customer is real and the account is not being opened for financial crime. In simple terms, **KYC is both an identity check and a risk check**.

Here, the **Prover** = customer, **Verifier** = bank, **Authority** = Government

### Steps:

1. Account Registration (username, password, mobile number, etc.)
2. Asking for personal details such as full name, DOB, address, etc.
3. Identity document upload such as NIC, passport or driving licence
4. Asking for proof of address (a utility bill, bank statement, tax letter will do it)
5. Liveness Check (selfie/short video/live face check) to confirm the person who gave the ID is actually the person who belongs to it.
6. Automated checks for the data consistency, if unclear things are there, they will be handled in manual review.
7. Result (approved/pending review/more info needed/rejected)

In this process, actually they want some selected data from the above data collection, but we have to give tons of data just for the verifications of the identity and the address. This is just a simple use case where a **ZK solution is needed to keep most of these sensitive data private**.

---

## References

[1] KYC Chain, "KYC verification process and common requirements," *KYC Chain*, Apr. 9, 2026. [Online]. Available: https://kyc-chain.com/kyc-verification-process-and-common-requirements/
