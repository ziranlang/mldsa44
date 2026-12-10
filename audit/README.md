# ML-DSA-44 source security audit

Source follow-up at `c28aac1`. Reviewed the shared C provider imports and
the provider-owned signature operation on Linux, Android and WebAssembly.
Current fingerprints in `report.json` cover `keys.ts`, `native.json`,
`openssl.c`, `prepare-android.sh` and `zx-package.json`.
Public key, expanded private key and
signature lengths are checked. The message has a checked UTF-8 byte limit.
Successful verification and provider errors remain distinct. The provider
clears private key, signature, message and hex scratch copies. Runtime
strings retain their normal lifetime. This review did not compare provider
internals against FIPS 204 or its errata.

## Earlier provider review

An internal authored source review of this module, kept separate from tests,
benchmarks and self-reporting. It records what was reviewed, the findings with
line and run evidence, and the limits of the review. This is not an external
independent audit and makes no such claim.

## Scope and method

Files reviewed at `e3f282a311a58e764683fccb7cf0e88f4afddc2a` were `keys.ts`,
`openssl.c`, `web.ts`, `service.json`, `prepare-android.sh` and
`zx-package.json`. The review covered the native,
browser and Android provider boundaries, request parsing and length limits,
key handling and cleansing, dependency pinning and the algorithm level.

Method: full line review of each file, then focused verification. Native
boundary probes through the public API checked accepted/rejected behavior for
correct-length, wrong-length, malformed and forged inputs (desktop_run
c9bac0398b3f4b3842ff3f53bca8db6be4ee); the cross-implementation matrix verified that @noble/post-quantum
and the native OpenSSL provider verify each other's ML-DSA-44 signatures in
both directions (desktop_run 67fe2b2d8745c70c4e3b3573feb29c301ca2); all four module C providers compile
clean with -Wall -Wextra (desktop_run 930870bc8f4b9bbecc94686eb9922e2324e2). No exploit or reproduction
work was performed and none is needed here.

## Findings

See report.json for the machine-readable list with evidence. Summary:

- MLDSA44-1 (low, open): a wrong-length signature fails the request with
  error 'request' (client-side length check in keys.ts and the exact-length
  decode in openssl.c), while modules/oqs reports the same input as
  valid:false. Both are safe; the divergence matters to shared envelope code
  and is left for the parent to normalize deliberately.
- MLDSA44-2 (low, accepted): guest hex strings can retain secret copies for
  their normal runtime lifetimes. The shared C provider cleanses private key,
  signature, message and hex scratch buffers.
- MLDSA44-3 (low, accepted): prepare-android.sh selects the newest installed
  NDK instead of pinning a revision. The OpenSSL 3.5.10 archive is
  digest-pinned and verified before extraction.
- MLDSA44-4 (low, open): no standing test suite ships with this module; the
  interop and boundary evidence above comes from review probes that were
  removed after the audit.
- MLDSA44-5 (info, accepted): the FIPS 204 errata comparison remains open at
  the provider-internals level. Source review covers the call boundary with
  OpenSSL. The historical Noble probe covers signature interoperability.

## Exclusions

- The scope covered the OpenSSL integration boundary and excluded libcrypto
  internals. The earlier interoperability probe used `@noble/post-quantum`
  0.7.1 as the independent peer.
- No side-channel, timing, fuzzing or penetration testing was performed; the
  owner scoped this audit to source review with safe accepted/rejected
  coverage.
- Standards facts: the NIST project and FIPS 204 pages were fetched and
  inspected directly on 2026-12-08; NIST IR 8547 and the CNSA 2.0/CSfC status
  rest on the coordinator same-day official-page evidence (the NSA FAQ fetch
  returned 403, so annex documents were used instead of the full FAQ).
- The mesh envelope, key persistence and transport layers are owned elsewhere
  and were not reviewed here.

## Verification log

- desktop_run c9bac0398b3f4b3842ff3f53bca8db6be4ee: native boundary probes through the public API
  (6 checks, including the wrong-length signature divergence).
- desktop_run 67fe2b2d8745c70c4e3b3573feb29c301ca2: cross-implementation matrix; noble and native
  ML-DSA-44 signatures verify in both directions.
- desktop_run 930870bc8f4b9bbecc94686eb9922e2324e2: all four module C providers compile clean with
  -Wall -Wextra against the pinned OpenSSL 3.5.10 headers.

The Android host dependency follow-up reviewed `8bf3d56`.
The shared host resolves app Java classes through the application class
loader on native-created threads. The provider source files matched
their review hashes and the manifest pins match the current cohort.

The package dependency follow-up reviewed `afb1ac6`. The
manifest aligns the exact dependency commits with the shared C bytes
revision. The previously reviewed provider source hashes matched.

The SDK follow-up reviewed `0c102bc`. The Text pin preserves the byte-length
function used by key parsing.

The declaration refresh advances the peer manifest pins for
ziran/bytes@346b36e1d0ea, ziran/host@3e9b517b8be8, ziran/text@699ee8292af7.

The manifest follow-up at `0f99a2289c95` verified the description edit.
All other manifest fields and reviewed source fingerprints matched.
