// Copyright 2024 Adobe. All rights reserved.
// This file is licensed to you under the Apache License,
// Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
// or the MIT license (http://opensource.org/licenses/MIT),
// at your option.

// Unless required by applicable law or agreed to in writing,
// this software is distributed on an "AS IS" BASIS, WITHOUT
// WARRANTIES OR REPRESENTATIONS OF ANY KIND, either express or
// implied. See the LICENSE-MIT and LICENSE-APACHE files for the
// specific language governing permissions and limitations under
// each license.

//! Tests are grouped here because the same test should pass using
//! the same test data regardless of which implementation is used.

#![allow(clippy::expect_used)]
#![allow(clippy::panic)]
#![allow(clippy::unwrap_used)]

mod esp;
#[cfg(feature = "unstable_post_quantum")]
mod ml_dsa;
mod signers;
mod validators;

#[cfg(not(feature = "unstable_post_quantum"))]
#[test]
#[cfg_attr(
    all(target_arch = "wasm32", not(target_os = "wasi")),
    wasm_bindgen_test::wasm_bindgen_test
)]
fn ml_dsa_oids_require_unstable_post_quantum() {
    for parameter_set in [0x11, 0x12, 0x13] {
        let bytes = [
            0x60,
            0x86,
            0x48,
            0x01,
            0x65,
            0x03,
            0x04,
            0x03,
            parameter_set,
        ];
        let oid = crate::Oid::new(&bytes);

        assert!(crate::validator_for_sig_and_hash_algs(&oid, &crate::oids::SHA256_OID).is_none());
    }
}
