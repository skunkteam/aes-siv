// #![cfg(target_arch = "wasm32")]

extern crate wasm_bindgen_test;

use aes_siv_wasm::Cipher;
use hex_literal::hex;
use wasm_bindgen::JsError;
use wasm_bindgen_test::wasm_bindgen_test;

#[wasm_bindgen_test]
#[test]
fn test_vectors() {
    // See: https://www.rfc-editor.org/rfc/rfc5297#appendix-A.1
    let key = hex!(
        "fffefdfc fbfaf9f8 f7f6f5f4 f3f2f1f0
        f0f1f2f3 f4f5f6f7 f8f9fafb fcfdfeff"
    );

    let ad = hex!(
        "10111213 14151617 18191a1b 1c1d1e1f
        20212223 24252627"
    );

    let plaintext = hex!("11223344 55667788 99aabbcc ddee");
    let cyphertext = hex!(
        "85632d07 c6e8f37f 950acd32 0a2ecc93
        40c02b96 90c4dc04 daef7f6a fe5c"
    );

    let mut cipher = unwrap_js_error(Cipher::new(&key));

    let encrypted = unwrap_js_error(cipher.encrypt(&ad, plaintext.to_vec()));
    assert_eq!(encrypted, cyphertext);
    let decrypted = unwrap_js_error(cipher.decrypt(&ad, encrypted));
    assert_eq!(decrypted, plaintext);

    let encrypted = unwrap_js_error(cipher.encrypt(&ad, plaintext.to_vec()));
    assert_eq!(encrypted, cyphertext);
    let decrypted = unwrap_js_error(cipher.decrypt(&ad, encrypted));
    assert_eq!(decrypted, plaintext);
}

fn unwrap_js_error<T>(result: Result<T, JsError>) -> T {
    // Cannot use unwrap here, because JsError does not implement Debug.
    let Ok(value) = result else { panic!(); };
    value
}
