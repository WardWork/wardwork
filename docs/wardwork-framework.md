# WardWork: a security library framework for Blood

*Prepared for Steve (blocksentience, llc). Project home: wardwork.org · github.com/wardwork. Revision 2, Dec 31, 2026.*

*Blood facts were checked against `anomalyco/blood` `dev` at `6be5308` and `74aa2a5`, plus its published security advisories. Minimum toolchain: v0.0.29.*

## 1. Summary

WardWork is a set of open source Blood packages for building security tools and secure software. It is specified so that US federal agencies and defense contractors can use it.

- **Blood is a good fit.** Authority (`needs`), failure (`fails`) and host access (`caps`) are visible in code, and linear types can make a check or a wipe mandatory.
- **Blood is not production-ready.** It is pre-alpha, and its cryptography, its TLS and its AWS-LC bindings are unaudited. Its maintainers say not to use its cryptography or TLS in production.
- **The federal path is real but narrow.** A FIPS 140-3 validated AWS-LC module now includes ML-KEM-1024 and ML-DSA-87. Blood's own AWS-LC package does not use that module, so WardWork must supply its own backend.
- **Standards are not relaxed to fit the tools.** Where a requirement can't be met today, it is recorded in the [exceptions register](#10-exceptions-register).

Build first: `ward.supply`, `ward.parse`, `ward.secret` and the `ward.fuzz` conventions. The `ward.crypto` FIPS backend starts alongside them, because everything federal depends on it.

### Rules for this specification

1. **Requirements are fixed; support status varies.** A gap becomes an exception with a closing condition. It never becomes a weaker requirement.
2. **Fail closed.** If a profile, sandbox or approved-mode check can't be satisfied, the operation fails. There is no silent fallback.
3. **Supports, not satisfies.** A library supports a control. Only an assessed system can satisfy one.
4. **Status labels.** *Defined* means the scope is settled, though APIs may still change before 1.0. *Provisional* means the definition itself is expected to change.
5. **API sketches are illustrative.** They follow syntax used in Blood's guides and source, but **have not been compiled**.

## 2. Project home and naming

| Item | Details |
|---|---|
| Name | WardWork. Wards are protective barriers. |
| Website and code | wardwork.org; github.com/wardwork/wardwork, a monorepo with `workspace.blood` at the root. The canonical copy is on a self-hosted Forgejo, mirrored to GitHub. |
| Packages | **The package name equals its namespace:** `ward.parse`, `ward.secret`, `ward.crypto`, `ward.crypto.awslc_fips`. |
| CLI | `wardwork`, not a bare `ward`, which is crowded on GitHub. |
| License | Apache-2.0, as already committed in the repository. It carries an explicit patent grant. |

**Why the names are dotted.** Blood refuses any declaration in a fetched package that falls outside that package's own name. A package called `ward_parse` may declare only `ward_parse` or `ward_parse.*`, so it could never provide `ward.parse`. This wouldn't show up in local development, because the rule applies only to fetched packages. Each dot-separated segment must match `[a-z][a-z0-9_]*`. Blood's own `crypto.awslc` uses the same scheme.

CI must therefore include a test that consumes every package **as a fetched Git dependency**, not only as a workspace member.

## 3. What Blood provides, and how far to trust it

| Feature | What WardWork uses it for | Limit |
|---|---|---|
| Ownership and borrow checking | Fewer memory-safety bugs | The checker "still accepts some unsafe programs" (SECURITY.md) |
| `linear` types | Values that must be consumed: secrets, grants | Traps skip `defer`, so cleanup may not run |
| `needs` / `fails` | Reviewable authority and closed error sets | Names a service, not a path or host. Closures inherit the caller's `needs` |
| `caps`, `Grant`, `allow_ffi` | Limiting fetched packages | Compile-time only. Doesn't limit services passed in by a caller. Native code runs with full process privileges |
| `priv` fields | Values only one namespace can construct | Depends on compiler correctness |
| `type T = u64 where ...`, `requires` | Bounded values | Checked at run time, and traps on violation |
| `std.crypto.Secret<T>` | Wiped, redacted key material | No `mlock` or dump exclusion. `expose_bytes` is public |
| `blood test --fuzz`, `pkg/verify` | Fuzzing, model checking | `--fuzz` needs the VM engine, so it does not cover native code |

### These guarantees have already been broken, and will be again

Blood published 40 advisories between Dec 25 and Dec 31, 2026 (2 critical, 20 high). All of the following are fixed in v0.0.29, but each one broke something WardWork relies on:

| Advisory | Broken assumption | Fixed in |
|---|---|---|
| GHSA-2vp4-jg9f-vfq2, GHSA-cjp6-mwgm-9966 | A `caps: []` package has no host access | 0.0.24, 0.0.27 |
| GHSA-43mg-34j6-59rp | Private and linear values can't be forged (some enum variants could be) | 0.0.24 |
| GHSA-fpr7-g92f-9774 | `Redacted` values are never printed | 0.0.23 |
| GHSA-xmp2-4vp4-q4ch | A SHA pin identifies the code you get | 0.0.23 |
| GHSA-7v7q-6j9q-867j and others | Safe code has no use-after-free | 0.0.24 |
| GHSA-mq3g-3x9j-x2rh (critical) | `tls.awslc` enforces certificate policy | 0.0.29 |

**Design consequences**

- Pin v0.0.29 or later. `ward.supply` fails a build that uses a toolchain with a known advisory.
- Proof types (`Grant`, `Principal`, `Valid<T>`) are **structs with private fields, never enums**.
- Compile-time authority is one layer. Isolation claims need `ward.sandbox` or a separate process.
- Each library has a regression test for every advisory that affects its assumptions.

## 4. Architecture

A package may depend only on packages in a **lower** layer.

```text
L4 Products .......... ward.detect
L3 Decisions ......... ward.authz, ward.update
L2 Evidence .......... ward.identity, ward.audit
L1 Mechanisms ........ ward.crypto (+ backends), ward.boundary, ward.guard, ward.sandbox*
L0 Foundations ....... ward.secret (includes constant-time), ward.parse
                       Blood toolchain, std, pkg

Tools and practice (not linked into products): ward.supply, ward.check, ward.fuzz, ward.wire*

* Provisional
```

- Every package has an explicit `caps` list, `[]` wherever possible. Omitting `caps` means "allow everything" for a workspace member, so CI rejects an omission.
- Every security service ships a fail-closed layer and a test layer. None has a default layer.
- Native code lives only in backend packages (`ward.crypto.*`, `ward.sandbox.linux`, and a small `ward.boundary` helper if needed), each with its own `allow_ffi` grant.
- Error types are closed enums that never carry secret or attacker-controlled bytes.

## 5. Library catalog

| Library | Layer | Status | Purpose | Priority |
|---|---|---|---|---|
| `ward.secret` | L0 | Defined | Load, hold, use and wipe secrets; constant-time helpers and CI workflow | P0 |
| `ward.parse` | L0 | Defined | Bounded decoding, then semantic validation, of untrusted input | P0 |
| `ward.supply` | Tool | Defined | SBOM/CBOM, grant diffs, advisory matching, provenance checks | P0 |
| `ward.fuzz` | Practice | Defined | Fuzzing, differential, known-answer and regression conventions | P0 |
| `ward.crypto` | L1 | Defined | Profile-enforcing cryptography over a validated module | P0 |
| `ward.check` | Tool | Defined | Compile-time detection of insecure patterns | P1 |
| `ward.boundary` | L1 | Defined | Safe file paths, queries, outbound requests and process arguments | P1 |
| `ward.guard` | L1 | Defined | Limits, quotas, timeouts | P1 |
| `ward.identity` | L2 | Defined | Verifies credentials and mints a `Principal`. Not an identity provider | P1 |
| `ward.audit` | L2 | Defined | Tamper-evident, post-quantum-signed audit log | P1 |
| `ward.authz` | L3 | Defined | Policy decisions and resource-bound grants | P1 |
| `ward.update` | L3 | Defined | Signed updates with rollback protection | P2 |
| `ward.sandbox` | L1 | **Provisional** | Runtime confinement | P2 |
| `ward.wire` | Practice | **Provisional** | Patterns for model-checked protocol state machines | P2 |
| `ward.detect` | L4 | Defined, deferred | Runtime detection over event streams | P3 |

Changes from revision 1: `ward.ct` merged into `ward.secret`. `ward.wire` became a set of patterns. `ward.crypto` moved to P0. `ward.identity`, `ward.boundary`, `ward.update` and `ward.check` are new.

## 6. Library definitions

### 6.1 ward.secret

**Threat:** secrets recovered from memory, logs, dumps or timing.

- Builds on `std.crypto.Secret<T>` and `Redacted<T>`. Adds a `SecretSource` service with file-descriptor, file and environment layers. File descriptors are preferred; environment variables are discouraged.
- Prefers `Secret.init_with` and `Secret.from_mut`, which avoid a stack copy. Secret text is stored as bytes, never `str`.
- **Constant time:** `ct_eq`, `ct_select` and a `Choice` type, plus a reusable workflow that runs BINSEC and ctgrind. Results apply only to the exact target, compiler version and flags tested.
- Release tests confirm that wipes survive optimization, because Blood issue #7226 reports `--release` removing one.

**Does not claim:** removal of register or spill copies, cleanup after a trap, protection from swap or core dumps, or prevention of hard-coded secrets. `ward.check` looks for hard-coded secrets.

### 6.2 ward.parse

**Threat:** malformed or hostile input, parser differentials, resource exhaustion.

Decoding and validation are separate steps with separate types, so "it parsed" can't be mistaken for "it is acceptable".

```rust
namespace ward.parse

pub struct Limits { max_bytes: u64 = 65536, max_depth: u64 = 32, max_items: u64 = 10000 }
pub enum ParseError { TooLarge { max: u64 }, TooDeep { max: u64 }, TooMany { max: u64 }, Malformed { at: u64 } }

pub struct Untrusted { priv raw: std.bytes.Bytes }
/// Well-formed and within limits. Says nothing about meaning.
pub struct Parsed<T> { priv value: T }
/// Passed the type's own semantic check.
pub struct Valid<T> { priv value: T }

pub trait Validate { fn validate(x: Self) -> bool }

pub fn json<T: std.Json>(input: Untrusted, limits: Limits) -> Parsed<T> fails { ParseError }
pub fn Parsed.check<T: Validate>(move p: Parsed<T>) -> Valid<T> fails { Rejected }
```

- Limits are enforced before allocation. Duplicate keys, trailing data and non-canonical forms are rejected by default.
- Keyed collections built from input use `std.SecureMap`. `std.Map` has a predictable hash.
- Range failures return errors. A `where` type is used only after a non-trapping `check`, so bad input can't crash the process.

### 6.3 ward.crypto

**Threat:** weak or unapproved algorithms, nonce reuse, unvalidated modules, quantum attack on long-lived data.

#### The problem

Blood's `crypto.Crypto` service can't support a federal profile:

- `crypto.awslc` states that it makes "no FIPS validation claim". It links AWS-LC 5.19.0, rebuilt with renamed symbols and CPU jitter entropy disabled. The validated module's policy allows no additions, deletions or alterations.
- The service has no way to report approved mode.
- AES-GCM takes a caller-supplied nonce. The module's approved general-purpose path generates the IV internally.
- It has no key agreement, KEM, post-quantum signature, KDF, plain hash or random-bytes operation.
- Even its Ed25519 verification calls an unaudited pure-Blood key check first.

#### The solution

WardWork defines its own service and ships its own backends.

| Package | FFI | Role |
|---|---|---|
| `ward.crypto` | No, `caps: []` | Service, key types, profiles, policy layer, fail-closed layer |
| `ward.crypto.awslc_fips` | Yes | The unmodified AWS-LC FIPS 4.0.0 module plus a small C shim outside the module boundary |
| `ward.crypto.awslc` | Yes | Commercial backend using the same pinned archive as `crypto.awslc`, with WardWork's own shim |

**The module.** AWS-LC FIPS 4.0.0 (static) is CMVP certificate **#5596**: FIPS 140-3, overall level 1, active, sunset Nov 18, 2031. The dynamic build is #5595. The certificate covers AES-GCM, AES-KW/KWP, SHA-2, SHA-3, HMAC, HKDF (as an SP 800-56C KDA), ECDSA, Ed25519, RSA, all three ML-KEM sizes and all three ML-DSA sizes.

**Profiles**

| | `Standard` | `Fips140` | `Cnsa20` |
|---|---|---|---|
| Backend | `awslc` | `awslc_fips` only | `awslc_fips` only |
| Encryption | AES-256-GCM | AES-128/256-GCM, internal IV | **AES-256-GCM only**, internal IV |
| Hash, MAC, KDF | SHA-256/384/512, HMAC, HKDF | Same, in the module | **SHA-384 or SHA-512 only** |
| Key establishment | X25519 + ML-KEM-768 hybrid | ML-KEM-768/1024, optionally hybrid with P-256/P-384 | **ML-KEM-1024 only** |
| Signatures | ML-DSA-65/87, Ed25519 | ML-DSA-65/87, ECDSA P-256/P-384, RSA of 2048 bits or more, Ed25519 | **ML-DSA-87 only** |
| Passwords | Argon2id | No password-hash API ([E-07](#10-exceptions-register)) | No password-hash API |

`Fips140` and `Cnsa20` are different obligations. FIPS 140-3 is about *validated modules*; CNSA 2.0 is about *which algorithms*. National security systems also need NSA/NIAP approval, which no library can provide.

**How the rules are enforced**

1. **Startup gate.** `Fips140` and `Cnsa20` fail to construct unless the module reports FIPS mode, version `AWS-LC FIPS 4.0.0` and passing self-tests, and the deployment declares its operating environment as one of the three states below. The state is available to `ward.audit`.
2. **Per-call indicator.** The shim wraps each operation in the module's approved-service check. A result that isn't approved is discarded and returned as an error.
3. **No nonces in the API.** The module generates the IV and the shim carries it in the sealed output. This removes revision 1's persisted nonce counter, which was unsafe after a rollback or VM restore and made `ward.crypto` depend on `ward.audit`.
4. **Bounded key use.** Random 96-bit IVs need a per-key limit: at most 2^32 encryptions under SP 800-38D. Each process gets a fresh data key, wrapped with AES-256-KWP by a longer-lived key, so no usage counter has to survive a restart.
5. **Keys are linear and typed by purpose.** A signing key can't be passed to an encryption call. Key generation happens in the module.
6. **No bypass.** In approved profiles, `ward.check` and `ward.supply` fail a build that reaches `std.crypto`, `crypto.Unaudited` or `crypto.awslc` for a security function.
7. **Agility.** Every stored output starts with a version and algorithm identifier, authenticated as part of the message.

```rust
namespace ward.crypto

@derive(Copy, Eq, Show) pub enum Profile { Standard, Fips140, Cnsa20 }
@derive(Copy, Eq, Show) pub enum Environment { Listed, UserAffirmed, Unlisted }

pub enum Error { NotApproved, NotInProfile, EnvironmentUnlisted, ModuleUnavailable, SelfTestFailed, KeyExhausted, AuthFailed, InvalidInput }

/// What the backend reports about itself. Read at startup, and available to ward.audit.
pub struct ModuleStatus {
    priv version: str
    priv certificate: Option<str>
    priv approved_mode: bool
    priv environment: Environment
    /// Required when `environment` is UserAffirmed.
    priv affirmation: Option<Affirmation>
}

pub struct Affirmation { affirmed_by: str, affirmed_at: u64, environment: str, basis: str }

pub linear struct DataKey { priv bytes: std.crypto.Secret<[u8; 32]>, priv sealed: u64 }
pub linear struct SigningKey { priv bytes: std.crypto.Secret<Vec<u8>> }
pub linear struct DecapsulationKey { priv bytes: std.crypto.Secret<Vec<u8>> }

/// Backends implement this. No default layer. Every operation fails with NotApproved
/// if the module's service indicator does not confirm an approved service.
pub shareable service Module {
    fn status() -> ModuleStatus fails { Error }
    fn random_into(mut out: [u8]) fails { Error }
    fn sha384(data: [u8]) -> [u8; 48] fails { Error }
    fn hmac_sha384(key: [u8], data: [u8]) -> [u8; 48] fails { Error }
    /// The module chooses the IV. It is carried inside `out`.
    fn aes256_gcm_seal_into(key: [u8], aad: [u8], plain: [u8], mut out: Vec<u8>) fails { Error }
    fn aes256_gcm_open_into(key: [u8], aad: [u8], sealed: [u8], mut out: Vec<u8>) fails { Error }
    fn mlkem1024_encapsulate(public_key: [u8], mut ciphertext: Vec<u8>, mut shared: [u8]) fails { Error }
    fn mlkem1024_decapsulate(secret_key: [u8], ciphertext: [u8], mut shared: [u8]) fails { Error }
    fn mldsa87_sign_into(secret_key: [u8], context: [u8], message: [u8], mut out: Vec<u8>) fails { Error }
    fn mldsa87_verify(public_key: [u8], context: [u8], message: [u8], signature: [u8]) -> bool fails { Error }
    // Key generation, KDF, key wrap and the other Fips140 algorithms are omitted here.
}

/// There is no nonce parameter. `mut key` because each call counts against the key's limit.
pub fn DataKey.seal(mut key: DataKey, aad: [u8], plain: [u8]) -> Vec<u8> needs { Module } fails { Error }
pub fn DataKey.open(key: DataKey, aad: [u8], sealed: [u8]) -> Vec<u8> needs { Module } fails { Error }
```

**Operating environment states.** The library can't prove where it is running, so the state is a deployment declaration, checked against what the system reports where possible.

| State | Meaning | Behavior in approved profiles |
|---|---|---|
| `Listed` | The operating system and hardware are on the certificate | Starts |
| `UserAffirmed` | Not on the certificate, but the user affirms compliance under CMVP Management Manual section 7.9.2: the module is unmodified, built as its security policy directs, and runs on a general-purpose platform with the listed or a compatible operating system | Starts only with a recorded affirmation: who, when, which environment, and why the operating system qualifies |
| `Unlisted` | Neither of the above. This is the default when nothing is declared | Refuses to start. There is no override |

`UserAffirmed` is weaker than `Listed`. NIST "makes no statement" about correct operation or the strength of generated keys there, and an assessor may still require a listed environment. See [E-02](#10-exceptions-register).

**Building the FIPS backend.** Build the exact source archive named in the security policy, with the policy's own commands, on each listed platform. Verify the archive hash, require `bssl isfips` to return 1, and publish build provenance. WardWork can't rename symbols or change flags. A CMVP-accredited lab should confirm that embedding the module in a Blood binary preserves its validated status. Until then, describe it as "built from the validated module's source following its security policy", not "FIPS validated".

**Not covered yet:** TLS. See [E-04](#10-exceptions-register).

### 6.4 ward.boundary

**Threat:** path traversal, injection, SSRF and argument injection. Blood's type system doesn't prevent these; the API has to.

| Area | Approach |
|---|---|
| Files | A `Root` holds a directory descriptor. Paths are opened component by component beneath it without following symlinks. There is no function that takes an absolute path string. |
| Queries | Only constant query text plus bound parameters. `sql.exec_script` is rejected by `ward.check` outside migrations. |
| Outbound requests | Destinations come from an allowlist. Blood's HTTP client already refuses private addresses and cleartext by default; WardWork keeps that on, and rechecks each redirect and resolved address. |
| Processes | An argument list, never a shell string. Values that start with `-` are refused where they could be read as options. |

### 6.5 ward.guard

**Threat:** resource exhaustion.

- Combines `with_timeout`, size limits, concurrency permits and rate limits.
- `pkg/ratelimit`'s keyed limiters use the unseeded `std.Map`. When full, they also refuse new clients and scan the whole table (Blood issue #373). WardWork hashes untrusted keys with a per-process secret and uses bounded eviction.
- A trap in one request can end the whole server (issue #960), so exposed services need a supervisor and separate worker processes.

### 6.6 ward.identity

**This is not a complete authentication system.** It answers one question: *is this credential genuine, current and meant for us?* If so, it returns a `Principal`. Agencies and contractors already run identity providers, and replacing them would add a large, high-risk product that WardWork doesn't need.

| In scope | Out of scope |
|---|---|
| Verifying OIDC/OAuth tokens from an external provider | Being an identity provider |
| Verifying client certificates, including PIV/CAC chains and revocation | Issuing certificates or cards |
| Verifying passkeys (WebAuthn) as a relying party | Registration, account recovery, login screens |
| Workload identity through mutual TLS | A user directory |
| Session creation, expiry, rotation and revocation | Storing or checking passwords |
| Recording assurance level and authentication time | Identity proofing |

```rust
namespace ward.identity

/// Only this namespace can build one, and only after verification succeeds.
pub struct Principal {
    priv issuer: str
    priv subject: str
    priv method: Method
    priv assurance: Assurance
    priv authenticated_at: u64
    priv expires_at: u64
}

pub service Verifier { fn verify(credential: ward.parse.Untrusted, audience: str) -> Principal fails { AuthnError } }
pub layer Verifier.DenyAll: Verifier {
    fn verify(credential: ward.parse.Untrusted, audience: str) -> Principal fails { AuthnError } { fail AuthnError.Rejected }
}
```

- Issuer, audience, algorithm and expiry are always checked. Algorithms are pinned per issuer, never taken from the token.
- Assurance values follow SP 800-63-4 (AAL and FAL), so policy can require phishing-resistant authentication.
- **Delivery order:** token verification and sessions first, then client certificates with PIV/CAC, then WebAuthn.

### 6.7 ward.authz

**Threat:** missing checks, confused deputy, access to someone else's object.

Revision 1's sketch was unsafe. `delete_doc(move g: Grant, id: DocId)` accepted a grant for document A together with the ID of document B. The grant now **carries** the resource, and protected functions take no separate identifier.

```rust
namespace ward.authz

pub trait Action { fn action_id(x: Self) -> str }
pub trait Resource { fn resource_id(x: Self) -> str }

@derive(Copy, Eq, Show) pub enum Decision { Allow, Deny }
pub enum Denied { NotPermitted, Expired, PolicyUnavailable }

pub service Authz {
    fn decide(p: ward.identity.Principal, action: str, resource: str) -> Decision fails { Denied }
    fn revision() -> u64
}
pub layer Authz.DenyAll: Authz {
    fn decide(p: ward.identity.Principal, action: str, resource: str) -> Decision fails { Denied } { .Deny }
    fn revision() -> u64 { 0 }
}

/// Permission for one principal to do one action to one resource, once.
pub linear struct Grant<A, R> {
    priv principal: ward.identity.Principal
    priv action: A
    priv resource: R
    priv policy_revision: u64
    priv expires_at: u64
}

pub fn authorize<A: Action, R: Resource>(p: ward.identity.Principal, move action: A, move resource: R)
    -> Grant<A, R> needs { Authz, std.sys.Clock } fails { Denied }

/// Checks expiry and policy revision again, then releases the resource.
pub fn Grant.redeem<A: Action, R: Resource>(move g: Grant<A, R>)
    -> R needs { Authz, std.sys.Clock } fails { Denied }

/// Consumes a grant that will not be used.
pub fn Grant.discard<A: Action, R: Resource>(move g: Grant<A, R>)
```

```rust
// Application code. The only DocId available is the one that was authorized,
// and a Grant<ReadDoc, DocId> does not type-check here.
fn delete_doc(move g: ward.authz.Grant<DeleteDoc, DocId>) needs { ward.authz.Authz, std.sys.Clock, Docs } fails { ward.authz.Denied, DocError } {
    let id = ward.authz.Grant.redeem(move g)?
    Docs.delete(id)?
}
```

- **Deny by default.** A policy error is a denial.
- **Time of check.** `redeem` rechecks expiry and policy revision. If the resource's owner can change, the storage operation must also be conditional on the version that was authorized.
- **In-process only.** Grants aren't serialized. Another process makes its own decision.
- **No bypass.** Protected storage functions are private to the package that takes the grant, so there is no unguarded route to them.
- Policy rules declare no `needs`, so they are deterministic and can be model-checked with `pkg/verify`.
- Allow and deny decisions are both sent to `ward.audit` by the application's wiring.

### 6.8 ward.audit

**Threat:** an insider or intruder altering, removing or forging records, including years later with a quantum computer.

**Post-quantum design**

| Element | Choice | Reason |
|---|---|---|
| Record hashing | SHA-384 through `ward.crypto` | Meets CNSA 2.0. `pkg/merkle` offers only 32-byte SHA-256 or BLAKE3, so WardWork implements the RFC 9162 tree over SHA-384 |
| Checkpoint signatures | **ML-DSA-87 in every profile** | Log signatures must remain trustworthy for years, so there is no classical-only option |
| Confidential fields | AES-256-GCM through `ward.crypto` | 256-bit symmetric keys are accepted by CNSA 2.0 |
| Algorithm identifiers | In every entry and checkpoint | Lets a log move to new algorithms by countersigning the old head |

A hash chain alone doesn't stop someone who holds the signing key, so the log adds:

1. **Epoch keys.** Each epoch has its own signing key. The old key signs the next public key and is then destroyed, so stealing today's key doesn't allow earlier epochs to be rewritten.
2. **Outside witnesses.** Checkpoints are sent to at least one independently administered witness that refuses inconsistent histories. **Without a witness, removing recent entries can't be detected**, and the library reports that state as `Unwitnessed`.
3. **Defined failure behavior.** If a record can't be written, the deployment has chosen either to stop the action or to continue with an alarm. There is no default.

```rust
namespace ward.audit

/// How a field is stored. Secrets have no representation here at all.
pub enum Field {
    Public { name: str, value: str }
    Sealed { name: str, ciphertext: Vec<u8> }
    Omitted { name: str }
}

pub struct Event { at_ns: u64, actor: str, action: str, resource: str, outcome: Outcome, fields: Vec<Field> }
pub struct Entry { seq: u64, epoch: u64, prev: [u8; 48], hash: [u8; 48], event: Event }
pub struct TreeHead { epoch: u64, size: u64, root: [u8; 48], next_key: Option<Vec<u8>> }
pub struct Checkpoint { version: u16, head: TreeHead, mldsa87_signature: Vec<u8> }

@derive(Copy, Eq, Show) pub enum Assurance { Unwitnessed, Witnessed { count: u32 } }

pub service AuditSink { fn append(e: Event) -> Entry fails { AuditError } }
pub service Witness { fn submit(c: Checkpoint) -> Vec<u8> fails { AuditError } }

pub fn verify(entries: [Entry], checkpoints: [Checkpoint], root_key: [u8]) -> Assurance
    needs { ward.crypto.Module } fails { AuditError }
```

- Entries are hashed over deterministic CBOR (RFC 8949 section 4.2), with distinct prefixes for entries, nodes and checkpoints.
- Crash recovery is tested with `std.sim`'s power-loss sweep. That is test evidence, not proof.
- Non-repudiation (AU-10) is supported only when signing keys are held where administrators can't use them freely.
- An ML-DSA-87 signature is 4,627 bytes, so sign checkpoints, not individual entries.

### 6.9 ward.update

**Threat:** malicious, stale or replayed updates.

- Follows the roles and checks of The Update Framework (TUF): separate root, targets, snapshot and timestamp roles, threshold signatures, expiry, and rollback protection.
- ML-DSA-87 signatures and SHA-384 digests. Artifacts are verified before they are opened.
- Automatic security updates can be switched off by the user, as the CRA expects.

### 6.10 ward.sandbox (Provisional)

> **This definition is expected to change.** Blood issue #9810 proposes deriving an OS sandbox from `caps` in the compiler. If that ships, this library becomes a thin layer for finer rules.

**Threat:** a compromised process or malicious native dependency.

- `needs` and `caps` say "file system" or "network", not *which* path or host. They can produce only coarse rules, such as no sockets without `.Net` or no `exec` without `.Process`.
- Useful confinement needs an **explicit policy** naming paths, ports and system-call groups. WardWork checks that the policy is no broader than the program's `caps`.
- Linux first, using Landlock and seccomp. A fetched package can't use raw pointers, so this needs a small C shim.
- Applied before worker threads start, and to all threads. If a rule can't be enforced on this kernel, startup fails.
- Hostile code belongs in a separate process, not just a sandboxed thread.

### 6.11 ward.wire (Provisional)

> **This definition is expected to change.** It begins as documentation and examples, and becomes a library only if real protocols show shared code worth packaging.

**Threat:** invalid protocol states, missing transitions, resource exhaustion.

- A pattern for protocol logic with no I/O: bytes and time in, actions out, with connection states as linear types.
- Each protocol has a `pkg/verify` model and a conformance test linking it to the implementation. A `Bounded` or `Sampled` result is evidence, not proof.
- It doesn't provide confidentiality or integrity in transit. That is TLS's job.

### 6.12 ward.supply

**Threat:** dependency confusion, widened grants, vulnerable or substituted packages.

- **Inventory:** CycloneDX 1.6, including cryptographic assets (CBOM), and SPDX 2.3.
- **Grant diff:** fails CI on a new `allow_ffi`, a wider `caps`, an omitted `caps`, or a dependency pinned to a branch or tag.
- **Advisories:** reads GitHub Security Advisories for Blood and its packages directly and publishes them in OSV format. This matters because none of Blood's 40 advisories has a CVE ID, so CVE-based scanners will miss them.
- **Exploitability statements:** VEX documents for findings that don't apply.
- **Two programs:** the analyzer needs only `[.Fs, .Stdio]`. Fetching advisories and verifying signatures is a separate program with network and cryptography access.
- Records a SHA-384 digest of each package beside Blood's BLAKE3 lock hash ([E-06](#10-exceptions-register)).

### 6.13 ward.check: compile-time detection

Finds insecure patterns before the program runs, using the compiler's JSON output where possible instead of a second parser.

| Rule | Finds |
|---|---|
| Authority | Omitted `caps`; new `allow_ffi`; authority a package doesn't use |
| Cryptography | `std.crypto`, `*.Unaudited` or `md5`/`sha1` reached in an approved profile |
| Hash flooding | `std.Map` or `Set` keyed by untrusted data |
| Injection | Built query text; shell strings; absolute paths from input |
| Secrets | Hard-coded credentials; secrets held in `str`; cleanup that relies on `defer` across code that may trap |
| Test-only code | `--dev` builds, `Clock.Fixed`, `Random.Fixed` or a fixed key in a release |

Rules that belong in the compiler are offered upstream to `blood lint` (issue #1482).

### 6.14 ward.detect: runtime detection

**`ward.detect` is a runtime library.** It watches events from running systems, such as logs and telemetry, for signs of attack.

| | Compile time (`ward.check`) | Runtime (`ward.detect`) |
|---|---|---|
| Question | Could this code be insecure? | Is something bad happening now? |
| Input | Source, manifests, lock file | Logs, audit entries, telemetry |
| User | Developer, CI | Operations, SOC |

Compile-time detection does make sense, but it is a different tool, so it is now `ward.check`. The two meet in one place: `ward.detect` rules are **validated and compiled at build time**, so a broken or unbounded rule fails the build, not the sensor.

- Sigma-style rules, bounded memory per rule, OpenTelemetry export.
- Rules come only from trusted sources, because code generation at build time has bypassed `caps` before.
- Deferred to P3. A SIEM or intrusion detection product falls into the CRA's stricter "important product" classes, so decide that deliberately.

### 6.15 ward.fuzz

- Every parser ships a fuzz target, a seed corpus and a second implementation to compare against.
- `blood test --fuzz` runs in Blood's VM and doesn't cover native code. AWS-LC bindings and C shims get separate native tests with `--release`, `--guard` and `--asan`.
- Known-answer tests: Wycheproof, plus NIST ACVP vectors for ML-KEM and ML-DSA.
- A regression suite for every Blood advisory listed in section 3, run on every toolchain update.

## 7. Compliance mapping

*Versions: SP 800-53 Release 5.2.0; SSDF (SP 800-218) v1.1, final, with v1.2 in draft; CSF 2.0; ISO/IEC 27001:2022 Annex A; OWASP ASVS 5.0; CRA Annex I. Mappings are WardWork's own analysis and need review by an assessor.*

| Library | SP 800-53 | SSDF | CSF 2.0 | ISO 27001 | ASVS 5.0 | CRA Annex I |
|---|---|---|---|---|---|---|
| `ward.secret` | SC-4, SC-12, IA-5, SA-11(1), SA-11(8) | PW.5, PW.8 | PR.DS-10 | 5.17, 8.10, 8.24 | V11, V13, V14 | I(2)(e), (m) |
| `ward.parse` | SI-10, SI-11, SC-5 | PW.5, PW.8 | PR.PS-06 | 8.26, 8.28 | V1, V2, V5 | I(2)(h), (j), (k) |
| `ward.crypto` | SC-12, SC-13, SC-28(1), IA-7 | PW.4, PW.9 | PR.DS-01, PR.DS-10 | 8.24 | V11 | I(2)(e), (f) |
| `ward.boundary` | SI-10, AC-3, AC-4, SC-7 | PW.5, PW.9 | PR.PS-06, PR.IR-01 | 8.26, 8.28 | V1, V5, V15 | I(2)(d), (j) |
| `ward.guard` | SC-5, SC-6 | PW.5, PW.9 | PR.IR-04 | 8.6 | V2, V15 | I(2)(h), (i) |
| `ward.identity` | IA-2, IA-5(2), IA-8, IA-9, AC-12, SC-23 | PW.1, PW.5 | PR.AA-01, PR.AA-03, PR.AA-04 | 5.16, 5.17, 8.5 | V6, V7, V9, V10 | I(2)(d) |
| `ward.authz` | AC-3, AC-6, AC-24, AC-25 | PW.1, PW.5 | PR.AA-05 | 5.15, 8.2, 8.3 | V8 | I(2)(d) |
| `ward.audit` | AU-2, AU-3, AU-5, AU-8, AU-9, AU-9(3), AU-10, AU-12 | PW.1 | PR.PS-04 | 5.28, 8.15, 8.17 | V16 | I(2)(f), (g), (l) |
| `ward.update` | SI-2, SI-7, CM-14 | PS.2, RV.2 | PR.PS-02 | 8.8, 8.19 | V15 | I(2)(c), (f); II |
| `ward.sandbox` | SC-39, SC-3, AC-6, CM-7, SA-24 | PW.9 | PR.PS-01, PR.PS-05 | 8.27 | V13, V15 | I(2)(j), (k) |
| `ward.wire` | SA-11, SA-17 | PW.1, PW.8 | PR.PS-06 | 8.27, 8.28 | V4 | I(2)(h) |
| `ward.supply` | SR-3, SR-4, SR-11, CM-8, CM-14, SA-15, RA-5 | PS.2, PS.3, PW.4, RV.1 | GV.SC, ID.AM-02, ID.RA-01, ID.RA-09 | 5.19 to 5.22, 8.8 | V15 | I(2)(a); II |
| `ward.check` | SA-11(1), SA-15 | PW.5, PW.7 | PR.PS-06, ID.RA-01 | 8.28, 8.29 | V15 | I(2)(a), (b) |
| `ward.detect` | SI-4, AU-6, IR-4 | None | DE.CM-01, DE.CM-09, DE.AE-02 | 8.16 | V16 | I(2)(l) |
| `ward.fuzz` | SA-11, SA-11(8) | PW.8 | ID.RA-01 | 8.29 | V15 | I(2)(a); II |

### Corrections to revision 1

- `ward.secret`: dropped SI-16, which concerns code execution, and SC-28, which concerns stored data. Added SC-4.
- `ward.secret` constant-time checks: added SA-11(1), because BINSEC is static analysis.
- `ward.sandbox`: dropped PO.5, which covers development environments.
- `ward.wire`: dropped SC-8 and SC-23, which TLS and session handling provide.
- `ward.supply`: dropped ISO 8.30, which covers outsourced development.
- `ward.detect`: dropped RV.1, which covers vulnerabilities in your own software.
- `ward.fuzz`: dropped SA-11(1), which is static analysis.

## 8. Regimes and customers

| Regime | Applies to | What WardWork does |
|---|---|---|
| **FIPS 140-3** | Federal systems; CUI | `Fips140` profile over certificate #5596. FIPS 140-2 certificates moved to the historical list in September 2026, so they are not a basis for new work |
| **CNSA 2.0** | National security systems | `Cnsa20` profile. New acquisitions are expected to support it from January 1, 2027. Products also need NIAP validation |
| **SP 800-171 / CMMC** | Defense contractors handling CUI | Requirement 3.13.11 needs FIPS-validated cryptography. CMMC Phase 2 was suspended in July 2026, but SP 800-171 Rev. 2 still applies |
| **FedRAMP** | Cloud services for agencies | The SP 800-53 mapping in section 7 |
| **SP 800-63-4** | Federal digital identity | Assurance levels in `ward.identity` |
| **SSDF** | Federal suppliers | v1.1 mapped. OMB M-26-05 made attestation optional for agencies, but contracts may still ask |
| **EU CRA** | Products sold in the EU | Annex I mapped. Reporting has applied to manufacturers since September 11, 2026; most other duties apply from December 11, 2027 |
| **SLSA v1.2** | Release integrity | Build L3 and Source L3 are the targets. The Source track suits Git-distributed packages |
| **OpenSSF Scorecard** | Project hygiene | Report the score honestly. Its automated checks don't recognize Blood tooling, so some points aren't currently reachable |
| **PCI DSS 4.0.1, HIPAA, SOC 2** | Commercial customers | Mappings to be written when a customer needs them |
| **NIS2, DORA** | EU essential services and finance | Same |
| **IEC 62443, FDA 524B, ISO/SAE 21434** | Industrial, medical, automotive | Out of scope until there is a product |
| **NIST AI RMF, AI 600-1** | AI features; agent-written code | Treat generated code as a supply-chain input that needs human review |

## 9. What Blood needs upstream

Issue numbers refer to `anomalyco/blood`. "New" means a search on Dec 31, 2026 found no matching issue. Check Blood's contribution rules before filing. Anything exploitable goes through a private advisory, not a public issue.

### Blocking: WardWork can't make its claims without these

| # | Need | Libraries | Upstream |
|---|---|---|---|
| U-1 | A sound ownership checker, with published criteria for "sound" | All | #10558, #717 |
| U-2 | `volatile_zero` must never be optimized away | `ward.secret`, `ward.crypto` | #7226, #7842 |
| U-3 | Cleanup, or at least secret wiping, when a trap occurs | `ward.secret`, `ward.guard` | #3113, #9085, #960 |
| U-4 | `caps` must bound a workspace member's own code, and omission must never be shown or accepted as `[]` | `ward.supply`, all | #952, #4859, #9122 |
| U-5 | TLS key exchange with ML-KEM-1024 and ML-DSA certificates, and support for a FIPS backend | `ward.crypto`, all networked use | #1857, #1345, #2227; FIPS backend is **new** |
| U-6 | Client certificates (mutual TLS) | `ward.identity` | #2227 |
| U-7 | Signed releases, verified by the installer | `ward.supply` | #997, #641 |

### Important: WardWork can work around these, at a cost

| # | Need | Libraries | Upstream |
|---|---|---|---|
| U-8 | `crypto.Crypto`: approved-mode status, internally generated nonces, KEM and ML-DSA operations | `ward.crypto` | **New**; related #1501, #11755, #12379 |
| U-9 | Machine-readable effective capabilities | `ward.supply`, `ward.check` | #10726 |
| U-10 | SBOM with cryptographic inventory | `ward.supply` | #10727 |
| U-11 | Public package tree hash, and an option for a FIPS-approved digest beside BLAKE3 | `ward.supply` | #10852; approved digest is **new** |
| U-12 | CVE IDs for advisories, or a machine-readable feed such as OSV | `ward.supply` | **New** |
| U-13 | OS sandbox derived from `caps` | `ward.sandbox` | #9810, #4292 |
| U-14 | Memory locking and dump exclusion for `Secret<T>` | `ward.secret` | **New**; related #6167 |
| U-15 | SHA-384 in `pkg/merkle`, with a replaceable hash provider | `ward.audit` | **New** |
| U-16 | JWT: RS256/ES256/ES384 built in; `verify_with` able to take ML-DSA signatures | `ward.identity` | #11696, #1346 |
| U-17 | Safe path joining and opening beneath a directory | `ward.boundary` | #13120; `openat2` support is **new** |
| U-18 | Seeded hashing and sound eviction in keyed rate limiters | `ward.guard` | #373 |
| U-19 | Lint rules for hash flooding and secret copies | `ward.check` | #1482 |
| U-20 | Constant-time testing on arm64 and with hardware acceleration | `ward.secret` | Documented gap; **new** as an issue |
| U-21 | An error when two packages supply different native libraries under one name | `ward.crypto` | #13538 |
| U-22 | Reproducible builds, including packages with C sources | `ward.supply` | #8521, #13577, #13788 |
| U-23 | Independent audit of cryptography and TLS | All | #10317 |

**Suggested order:** comment on U-2, U-4 and U-5 with WardWork's use case first, then propose U-8, because its shape affects `ward.crypto` directly.

## 10. Exceptions register

Each entry is a place where a standard's requirement can't be met today. The requirement still stands. An exception closes only when its condition is met and the evidence is recorded here.

| ID | Requirement | What can't be supported today | Until then | Closes when |
|---|---|---|---|---|
| E-01 | Production-grade, memory-safe foundation (CISA, SSDF PW.4) | Blood is pre-alpha, its checker is unsound in known cases, and its cryptography is unaudited | No production or CUI use. Do not claim memory safety without this caveat | Blood 1.0 or equivalent maintainer statement, U-1 closed, and an independent audit |
| E-02 | FIPS 140-3 tested environment | Certificate #5596 lists only Amazon Linux 2023 on three bare-metal EC2 types (Intel Xeon 8375C, AMD EPYC 4th generation, Graviton4), with no hypervisor. Elsewhere NIST makes no statement about correct operation or key strength. The module's CPU-jitter entropy source was tested only on that bare metal, so VMs need particular care | Amazon Linux 2023 on other general-purpose hardware or in a VM may run as `UserAffirmed`. Another Linux qualifies only if it is a "compatible" operating system, which an accredited lab should confirm. Everything else is `Unlisted` and refused | The environment appears on a certificate |
| E-03 | FIPS 140-3 module installed per its security policy | No one has confirmed that a Blood binary embedding the module meets the policy. The C shim and Blood code are outside the module | Say "built from the validated module's source", never "FIPS validated" | An accredited lab confirms in writing |
| E-04 | Validated, CNSA 2.0 protection in transit (SC-8, SC-13) | Blood's TLS uses an unvalidated module and has no ML-KEM or ML-DSA support | Terminate TLS in a separately validated product. Its own CNSA 2.0 support must be checked | U-5 closed, and TLS runs on the validated module |
| E-05 | CNSA 2.0 firmware signing with LMS or XMSS | The security policy for #5596 doesn't list either | Use ML-DSA-87, which is also accepted for software signing. Hardware that requires LMS/XMSS isn't supported | A validated implementation is available |
| E-06 | Approved hash for integrity (SI-7, SC-13) | Blood's lock file uses BLAKE3, which isn't FIPS-approved | `ward.supply` records and checks SHA-384 digests | U-11 closed |
| E-07 | Password storage with approved cryptography (SP 800-63B-4) | Argon2 isn't FIPS-approved, and the module's PBKDF2 is approved for storage keys only | Approved profiles have no password API. Use an external identity provider, PIV/CAC or passkeys | An approved scheme is available in a validated module |
| E-08 | Post-quantum source and release signatures | Git signing and Sigstore use classical signatures | Sign releases with ML-DSA-87 as well, and distribute the key separately | The tools support ML-DSA |
| E-09 | CNSA 2.0 identity | Identity providers, PIV/CAC cards and passkeys mostly use classical signatures | Record the algorithm in `Principal` so policy can restrict it. Such logins aren't CNSA 2.0 compliant | Issuers offer ML-DSA-87 |
| E-10 | NIAP or NSA approval for national security systems | A library can't obtain this for a product | State that it is the product vendor's responsibility | Not closable by WardWork |
| E-11 | Clearing residual secrets (SC-4) | Traps skip wiping; register copies may remain; no memory locking | Keep keys in a small separate process, disable core dumps and encrypt swap | U-2, U-3 and U-14 closed |
| E-12 | Side-channel evidence on all targets | Constant-time CI in Blood covers x86-64 only, with limits | Claims name the tested target and flags | U-20 closed |
| E-13 | Same controls on all platforms | The FIPS module and sandbox are Linux only | macOS and Windows support only `Standard`, without a sandbox | Equivalent backends exist |
| E-14 | Independent code review (SSDF PW.7, SLSA Source L4) | A solo maintainer can't provide two-person review | Record the gap. Packages with cryptography or FFI need an outside reviewer before release | A second qualified maintainer |
| E-15 | Hardware-protected signing keys | The module is software-only at level 1, and there is no HSM or TPM support | Release and audit root keys stay offline | A PKCS#11 or equivalent backend |
| E-16 | CNSA 2.0 checked against NSA's own text | NSA's documents couldn't be downloaded, so the profile relies on a secondary source | Treat `Cnsa20` as a draft | The current NSA FAQ (reported as v2.2, October 2026) and algorithm list are read and compared |
| E-17 | TUF interoperability | No confirmed standard TUF key type for ML-DSA | `ward.update` uses its own identifier and won't work with stock TUF clients | A standard identifier is published |

## 11. Governance and release

- Every library keeps an assurance case: threats, what the compiler enforces, what is checked at run time, test evidence and open exceptions.
- A release lists the exceptions that apply to it. A release that claims an approved profile without them is blocked.
- Pin the toolchain and dependencies by commit SHA, and verify content digests.
- Follow Blood advisories daily. A fix that affects a WardWork assumption triggers a rebuild and a regression run.
- Publish `SECURITY.md`, private reporting and a 90-day disclosure policy. Request CVE IDs for WardWork's own vulnerabilities.
- Never run `--dev` builds with real secrets.

`build-on-blood/blood-cages` overlaps with parts of `ward.boundary` and `ward.guard`. It calls itself audited, but no independent audit was found, and it is days old. Watch it; don't depend on it.

## 12. Roadmap

| Phase | Work | Exit condition |
|---|---|---|
| **0. Foundation** (January 2027) | Repository, CI, threat-model and assurance templates, fetched-package test, advisory regression suite. Read NSA's CNSA 2.0 documents. Open the priority upstream discussions | Every package builds as a fetched dependency |
| **1. Core** (Q1) | `ward.supply`, `ward.parse`, `ward.secret`. Prototype `ward.crypto.awslc_fips` on Amazon Linux 2023 | The module reports approved mode from a Blood program, or the reason it can't is recorded |
| **2. Trust** (Q2) | `ward.crypto` profiles, `ward.audit`, `ward.identity` tokens and sessions, `ward.authz`, `ward.check` | Policies model-checked; audit log passes crash and tamper tests |
| **3. Boundaries** (Q3) | `ward.boundary`, `ward.guard`, `ward.identity` certificates, `ward.update`. Revisit `ward.sandbox` and `ward.wire` | The provisional definitions are confirmed, changed or dropped |
| **4. Assurance** (Q4) | Independent audit, lab consultation, CRA documentation | Audit findings closed or recorded as exceptions |

Production and CUI use stay blocked by E-01, whatever the roadmap status.

## 13. Open decisions

1. **First federal environment.** Amazon Linux 2023 is the working assumption. It also runs outside AWS as a KVM, VMware or Hyper-V guest, as `UserAffirmed`. Will the first customer's assessor accept that, or require a `Listed` environment? Red Hat first needs a compatibility opinion from a lab. Amazon Linux 2023 support ends June 30, 2029, before the certificate's 2031 sunset.
2. **National security systems or CUI only?** NSS adds CNSA 2.0 and NIAP. CUI needs FIPS 140-3.
3. **Who is the second reviewer** for cryptography and FFI?
4. **Who runs the audit witness?** It must be administered separately from the logged system.
5. **What is the first product?** That decides whether `ward.detect` or an agent-security gateway comes first.

## 14. Sources

**Blood:** [repository](https://github.com/anomalyco/blood) · [security policy](https://github.com/anomalyco/blood/blob/dev/.github/SECURITY.md) · [advisories](https://github.com/anomalyco/blood/security/advisories) · [packages guide](https://github.com/anomalyco/blood/blob/dev/docs/guide/packages.md) · [effects guide](https://github.com/anomalyco/blood/blob/dev/docs/guide/effects.md) · [`crypto.awslc`](https://github.com/anomalyco/blood/blob/dev/pkg/crypto/awslc/README.md) · [AWS-LC prebuilds](https://github.com/anomalyco/awslc) · [constant-time coverage](https://github.com/anomalyco/blood/blob/dev/pkg/tls/README.md#ci-verification-coverage)

**Cryptography:** [CMVP certificate #5596](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5596) and its [security policy](https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5596.pdf) · [certificate #5595](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5595) · [CMVP](https://csrc.nist.gov/projects/cryptographic-module-validation-program) · [CMVP Management Manual, Nov 20, 2026](https://csrc.nist.gov/csrc/media/Projects/cryptographic-module-validation-program/documents/fips%20140-3/FIPS-140-3-CMVP%20Management%20Manual.pdf) · [Amazon Linux 2023 outside EC2](https://docs.aws.amazon.com/linux/al2023/ug/outside-ec2-supported-configurations.html) and [support dates](https://docs.aws.amazon.com/linux/al2023/release-notes/support-information.html) · [CNSA 2.0 guide (secondary source)](https://postquantum.com/cnsa-2-0/complete-guide/)

**Frameworks:** [SP 800-53 Release 5.2.0](https://csrc.nist.gov/news/2025/nist-releases-revision-to-sp-800-53-controls) · [SSDF v1.1](https://csrc.nist.gov/pubs/sp/800/218/final) · [SSDF v1.2 draft](https://csrc.nist.gov/pubs/sp/800/218/r1/ipd) · [OMB M-26-05](https://www.whitehouse.gov/wp-content/uploads/2026/01/M-26-05-Adopting-a-Risk-based-Approach-to-Software-and-Hardware-Security.pdf) · [CMMC status](https://dodcio.defense.gov/cmmc/About) · [CSF](https://www.nist.gov/cyberframework) · [ASVS](https://github.com/OWASP/ASVS) · [SLSA v1.2](https://slsa.dev/spec/v1.2/whats-new) · [CRA, Regulation 2024/2847](https://eur-lex.europa.eu/eli/reg/2024/2847/oj) · [CRA reporting](https://digital-strategy.ec.europa.eu/en/policies/cra-reporting) · [Scorecard checks](https://github.com/ossf/scorecard/blob/main/docs/checks.md)
