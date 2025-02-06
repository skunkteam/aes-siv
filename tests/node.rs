use aes_siv_wasm::Cipher;
use hex_literal::hex;
use js_sys::Error;
use wasm_bindgen::JsValue;
use wasm_bindgen_test::wasm_bindgen_test;

#[wasm_bindgen_test]
#[test]
fn test_vectors() -> Result<(), JsValue> {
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

    let mut cipher = Cipher::new(&key)?;

    assert_eq!(cipher.encrypt(&ad, plaintext.to_vec())?, cyphertext);
    assert_eq!(cipher.encrypt(&ad, plaintext.to_vec())?, cyphertext);
    assert_eq!(cipher.decrypt(&ad, cyphertext.to_vec())?, plaintext);
    assert_eq!(cipher.decrypt(&ad, cyphertext.to_vec())?, plaintext);
    Ok(())
}

#[wasm_bindgen_test]
#[test]
fn test_errors() -> Result<(), JsValue> {
    let key = [1, 2, 3];
    assert_eq!(&get_err_msg(Cipher::new(&key)), "invalid key length");

    let key = hex!(
        "fffefdfc fbfaf9f8 f7f6f5f4 f3f2f1f0
         f0f1f2f3 f4f5f6f7 f8f9fafb fcfdfeff"
    );
    let mut cipher = Cipher::new(&key)?;

    let ad = hex!(
        "10111213 14151617 18191a1b 1c1d1e1f
         20212223 24252627"
    );
    assert_eq!(
        &get_err_msg(cipher.decrypt(&ad, vec![1, 2, 3])),
        "error while decrypting"
    );
    Ok(())
}

fn get_err_msg<T>(result: Result<T, impl Into<JsValue>>) -> String {
    let err: JsValue = result.map(|_| ()).unwrap_err().into();
    let err: Error = err.into();
    err.message().as_string().unwrap()
}
