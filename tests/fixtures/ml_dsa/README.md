# ML-DSA known-answer vectors

These are public NIST ACVP test vectors, not production credentials.
Only public keys, messages, and signatures are copied; no private keys are
included.

Source: [NIST ACVP-Server ML-DSA-sigGen-FIPS204/internalProjection.json](https://github.com/usnistgov/ACVP-Server/blob/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-DSA-sigGen-FIPS204/internalProjection.json).
The source revision is pinned to
`c719d09ba78c58c8a2083f0967c23fafb2e088bc`.

Each four-line record contains a test-case ID and expected result, followed
by hex-encoded public key, message, and signature.
The tests wrap the public key in RFC 9881 DER SPKI without parameters.

| Parameter set | Pure, empty context (accepted) | Pure, nonempty context (rejected) | HashML-DSA, empty context (rejected) |
| --- | --- | --- | --- |
| ML-DSA-44 | 8 | 1 | 19 |
| ML-DSA-65 | 45 | 31 | 54 |
| ML-DSA-87 | 66 | 61 | 86 |

All nine signatures are valid for their original NIST inputs. The rejection
cases establish that this crate's pure, empty-context API cannot accidentally
accept nonempty contexts or the distinct prehashed algorithm.
