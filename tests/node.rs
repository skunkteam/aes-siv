use aes_siv_wasm::Cipher;
use hex_literal::hex;

// RFC 5297 Appendix A.1 deterministic AEAD test vector
// https://www.rfc-editor.org/rfc/rfc5297#appendix-A.1
const RFC_KEY: [u8; 32] = hex!(
    "fffefdfc fbfaf9f8 f7f6f5f4 f3f2f1f0
     f0f1f2f3 f4f5f6f7 f8f9fafb fcfdfeff"
);

const RFC_AD: [u8; 24] = hex!(
    "10111213 14151617 18191a1b 1c1d1e1f
     20212223 24252627"
);

const RFC_PLAINTEXT: [u8; 14] = hex!("11223344 55667788 99aabbcc ddee");

const RFC_CIPHERTEXT: [u8; 30] = hex!(
    "85632d07 c6e8f37f 950acd32 0a2ecc93
     40c02b96 90c4dc04 daef7f6a fe5c"
);

fn pattern_bytes(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| ((i.wrapping_mul(31).wrapping_add(seed as usize)) & 0xff) as u8)
        .collect()
}

/// Native host tests (`cargo test`).
///
/// `JsError::new(...)` cannot be invoked on non-wasm32 targets because `wasm-bindgen`
/// error construction calls imported JS host functions; therefore error-path tests run
/// under `#[cfg(target_arch = "wasm32")]` via `wasm-pack test --release --node`, while
/// native `cargo test` verifies pure-Rust happy-path cryptographic behavior.
#[cfg(not(target_arch = "wasm32"))]
mod host_tests {
    use super::*;

    fn unwrap_ok<T, E>(res: Result<T, E>, msg: &str) -> T {
        match res {
            Ok(v) => v,
            Err(_) => panic!("{msg}"),
        }
    }

    #[test]
    fn host_rfc5297_a1_roundtrip_and_determinism() {
        let mut cipher = unwrap_ok(
            Cipher::new(RFC_KEY.to_vec()),
            "valid 32-byte key must succeed",
        );

        let ct1 = unwrap_ok(cipher.encrypt(&RFC_AD, RFC_PLAINTEXT.to_vec()), "encrypt");
        let ct2 = unwrap_ok(
            cipher.encrypt(&RFC_AD, RFC_PLAINTEXT.to_vec()),
            "repeat encrypt",
        );
        assert_eq!(ct1, RFC_CIPHERTEXT);
        assert_eq!(ct2, RFC_CIPHERTEXT);

        let pt1 = unwrap_ok(cipher.decrypt(&RFC_AD, ct1), "decrypt");
        let pt2 = unwrap_ok(
            cipher.decrypt(&RFC_AD, RFC_CIPHERTEXT.to_vec()),
            "repeat decrypt",
        );
        assert_eq!(pt1, RFC_PLAINTEXT);
        assert_eq!(pt2, RFC_PLAINTEXT);
    }

    #[test]
    fn host_empty_and_block_boundary_roundtrips() {
        let mut cipher = unwrap_ok(Cipher::new(RFC_KEY.to_vec()), "valid key");
        let lengths = [0usize, 1, 15, 16, 17, 31, 32, 33, 64];

        for &aad_len in &[0usize, 15, 16, 17, 32] {
            let aad = pattern_bytes(aad_len, 0x11);
            for &pt_len in &lengths {
                let pt = pattern_bytes(pt_len, 0x5a);
                let ct1 = unwrap_ok(cipher.encrypt(&aad, pt.clone()), "encrypt");
                let ct2 = unwrap_ok(cipher.encrypt(&aad, pt.clone()), "repeat encrypt");
                assert_eq!(ct1.len(), pt_len + 16);
                assert_eq!(ct1, ct2);

                let dec = unwrap_ok(cipher.decrypt(&aad, ct1), "decrypt");
                assert_eq!(dec, pt);
            }
        }
    }

    #[test]
    fn host_encrypt_reserves_exact_tag_capacity() {
        let mut cipher = unwrap_ok(Cipher::new(RFC_KEY.to_vec()), "new");

        for n in [17usize, 32, 64] {
            let pt = vec![0x5au8; n];
            assert_eq!(pt.len(), n);
            assert_eq!(pt.capacity(), n);

            let ct = unwrap_ok(cipher.encrypt(&RFC_AD, pt), "encrypt");
            assert_eq!(ct.len(), n + aes_siv::siv::IV_SIZE);
            assert_eq!(ct.capacity(), n + aes_siv::siv::IV_SIZE);
        }
    }
}

/// WebAssembly / Node.js tests (`wasm-pack test --release --node`).
#[cfg(target_arch = "wasm32")]
mod wasm_tests {
    use super::*;
    use js_sys::Error;
    use wasm_bindgen::JsValue;
    use wasm_bindgen_test::wasm_bindgen_test;

    fn get_err_msg<T>(result: Result<T, impl Into<JsValue>>) -> String {
        let err: JsValue = result.map(|_| ()).unwrap_err().into();
        let err: Error = err.into();
        err.message().as_string().unwrap()
    }

    fn assert_decrypt_fails_and_recovers(
        cipher: &mut Cipher,
        bad_aad: &[u8],
        bad_ct: Vec<u8>,
        valid_aad: &[u8],
        valid_pt: &[u8],
        valid_ct: &[u8],
    ) {
        assert_eq!(
            get_err_msg(cipher.decrypt(bad_aad, bad_ct)),
            "error while decrypting"
        );

        // Ensure the same Cipher instance remains completely uncorrupted after auth failure.
        assert_eq!(
            cipher.encrypt(valid_aad, valid_pt.to_vec()).unwrap(),
            valid_ct
        );
        assert_eq!(
            cipher.decrypt(valid_aad, valid_ct.to_vec()).unwrap(),
            valid_pt
        );
    }

    #[wasm_bindgen_test]
    fn test_rfc5297_a1_vector() -> Result<(), JsValue> {
        let mut cipher = Cipher::new(RFC_KEY.to_vec())?;

        assert_eq!(
            cipher.encrypt(&RFC_AD, RFC_PLAINTEXT.to_vec())?,
            RFC_CIPHERTEXT
        );
        assert_eq!(
            cipher.encrypt(&RFC_AD, RFC_PLAINTEXT.to_vec())?,
            RFC_CIPHERTEXT
        );
        assert_eq!(
            cipher.decrypt(&RFC_AD, RFC_CIPHERTEXT.to_vec())?,
            RFC_PLAINTEXT
        );
        assert_eq!(
            cipher.decrypt(&RFC_AD, RFC_CIPHERTEXT.to_vec())?,
            RFC_PLAINTEXT
        );
        Ok(())
    }

    #[wasm_bindgen_test]
    fn test_empty_plaintext_and_aad_combinations() -> Result<(), JsValue> {
        let mut cipher = Cipher::new(RFC_KEY.to_vec())?;

        let cases: &[(&[u8], &[u8])] = &[
            (b"", b""),
            (&RFC_AD, b""),
            (b"", &RFC_PLAINTEXT),
            (&[0x00], b""),
            (b"", &[0x00]),
        ];

        for &(aad, pt) in cases {
            let ct1 = cipher.encrypt(aad, pt.to_vec())?;
            let ct2 = cipher.encrypt(aad, pt.to_vec())?;
            assert_eq!(ct1.len(), pt.len() + 16);
            assert_eq!(ct1, ct2);
            assert_eq!(cipher.decrypt(aad, ct1)?, pt);
        }

        // Empty AAD ([b""]) must be cryptographically distinct from single-byte [0x00] AAD.
        let ct_empty_aad = cipher.encrypt(b"", RFC_PLAINTEXT.to_vec())?;
        let ct_zero_aad = cipher.encrypt(&[0x00], RFC_PLAINTEXT.to_vec())?;
        assert_ne!(ct_empty_aad, ct_zero_aad);
        assert_decrypt_fails_and_recovers(
            &mut cipher,
            &[0x00],
            ct_empty_aad.clone(),
            b"",
            &RFC_PLAINTEXT,
            &ct_empty_aad,
        );

        Ok(())
    }

    #[wasm_bindgen_test]
    fn test_block_boundary_lengths() -> Result<(), JsValue> {
        let mut cipher = Cipher::new(RFC_KEY.to_vec())?;
        let boundary_lengths = [15usize, 16, 17, 31, 32, 33];

        for &aad_len in &[0usize, 15, 16, 17, 31, 32, 33] {
            let aad = pattern_bytes(aad_len, 0x23);
            for &pt_len in &boundary_lengths {
                let pt = pattern_bytes(pt_len, 0x77);
                let ct1 = cipher.encrypt(&aad, pt.clone())?;
                let ct2 = cipher.encrypt(&aad, pt.clone())?;
                assert_eq!(ct1.len(), pt_len + 16);
                assert_eq!(ct1, ct2);
                assert_eq!(cipher.decrypt(&aad, ct1)?, pt);
            }
        }
        Ok(())
    }

    #[wasm_bindgen_test]
    fn test_invalid_key_lengths() {
        for len in [0usize, 1, 15, 16, 24, 31, 33, 64] {
            let key = vec![0x42u8; len];
            assert_eq!(get_err_msg(Cipher::new(key)), "invalid key length");
        }
    }

    #[wasm_bindgen_test]
    fn test_short_ciphertexts_0_to_15() -> Result<(), JsValue> {
        let mut cipher = Cipher::new(RFC_KEY.to_vec())?;

        for aad in [&[][..], &RFC_AD[..]] {
            for len in 0usize..=15 {
                let short_ct = pattern_bytes(len, 0x99);
                assert_decrypt_fails_and_recovers(
                    &mut cipher,
                    aad,
                    short_ct,
                    &RFC_AD,
                    &RFC_PLAINTEXT,
                    &RFC_CIPHERTEXT,
                );
            }
        }
        Ok(())
    }

    #[wasm_bindgen_test]
    fn test_mac_tamper_and_auth_failures_with_recovery() -> Result<(), JsValue> {
        let mut cipher = Cipher::new(RFC_KEY.to_vec())?;

        // Test across empty (0B), short RFC (14B), and multi-block (64B) messages
        let multi_aad = pattern_bytes(32, 0x19);
        let multi_pt = pattern_bytes(64, 0x45);
        let empty_ct = cipher.encrypt(&RFC_AD, Vec::new())?;
        let multi_ct = cipher.encrypt(&multi_aad, multi_pt.clone())?;

        let profiles: [(&[u8], &[u8], &[u8]); 3] = [
            (&RFC_AD, &[], &empty_ct),
            (&RFC_AD, &RFC_PLAINTEXT, &RFC_CIPHERTEXT),
            (&multi_aad, &multi_pt, &multi_ct),
        ];

        for &(aad, pt, ct) in &profiles {
            // 1. Flipped tag bits (first, middle, last, and Q-mask bits V[8]^0x80 & V[12]^0x80)
            for &(idx, mask) in &[
                (0usize, 0x01u8),
                (7, 0x10),
                (15, 0x01),
                (8, 0x80),
                (12, 0x80),
            ] {
                let mut mutated = ct.to_vec();
                mutated[idx] ^= mask;
                assert_decrypt_fails_and_recovers(&mut cipher, aad, mutated, aad, pt, ct);
            }
            {
                let mut both_q = ct.to_vec();
                both_q[8] ^= 0x80;
                both_q[12] ^= 0x80;
                assert_decrypt_fails_and_recovers(&mut cipher, aad, both_q, aad, pt, ct);
            }

            // 2. Flipped ciphertext body bits (when plaintext is non-empty)
            if !pt.is_empty() {
                let first_body = 16;
                let mid_body = 16 + pt.len() / 2;
                let last_body = ct.len() - 1;
                for &(idx, mask) in &[(first_body, 0x01u8), (mid_body, 0x08), (last_body, 0x80)] {
                    let mut mutated = ct.to_vec();
                    mutated[idx] ^= mask;
                    assert_decrypt_fails_and_recovers(&mut cipher, aad, mutated, aad, pt, ct);
                }
            }

            // 3. Truncated and extended ciphertexts
            assert_decrypt_fails_and_recovers(
                &mut cipher,
                aad,
                ct[..ct.len() - 1].to_vec(),
                aad,
                pt,
                ct,
            );
            let mut extended = ct.to_vec();
            extended.push(0x00);
            assert_decrypt_fails_and_recovers(&mut cipher, aad, extended, aad, pt, ct);

            // 4. Wrong AAD (empty, bit flip, trailing byte, swapped with plaintext)
            assert_decrypt_fails_and_recovers(&mut cipher, b"", ct.to_vec(), aad, pt, ct);
            let mut flipped_aad = aad.to_vec();
            flipped_aad[0] ^= 0x01;
            assert_decrypt_fails_and_recovers(&mut cipher, &flipped_aad, ct.to_vec(), aad, pt, ct);
            let mut extended_aad = aad.to_vec();
            extended_aad.push(0x00);
            assert_decrypt_fails_and_recovers(&mut cipher, &extended_aad, ct.to_vec(), aad, pt, ct);
            assert_decrypt_fails_and_recovers(&mut cipher, pt, ct.to_vec(), aad, pt, ct);
        }

        // 5. Wrong keys: 1-bit flip in K1, 1-bit flip in K2, and swapped K1/K2
        let mut wrong_k1 = RFC_KEY;
        wrong_k1[0] ^= 0x01;
        let mut wrong_k2 = RFC_KEY;
        wrong_k2[16] ^= 0x01;
        let mut swapped_k1_k2 = [0u8; 32];
        swapped_k1_k2[..16].copy_from_slice(&RFC_KEY[16..]);
        swapped_k1_k2[16..].copy_from_slice(&RFC_KEY[..16]);

        for bad_key in [wrong_k1, wrong_k2, swapped_k1_k2] {
            let mut wrong_cipher = Cipher::new(bad_key.to_vec())?;
            let own_ct = wrong_cipher.encrypt(&RFC_AD, RFC_PLAINTEXT.to_vec())?;
            assert_decrypt_fails_and_recovers(
                &mut wrong_cipher,
                &RFC_AD,
                RFC_CIPHERTEXT.to_vec(),
                &RFC_AD,
                &RFC_PLAINTEXT,
                &own_ct,
            );
        }

        Ok(())
    }
}
