use aes_siv::{siv::Aes128Siv, KeyInit};
use wasm_bindgen::prelude::*;

// The chosen algorithm (AES-CMAC-SIV with a 128-bit key). Note that the chosen key-size here (128
// in this case) must be half the size of the key that is passed to the constructor of Cipher. In
// other words, the key to `Cipher` must be 256-bit long.
type Algorithm = Aes128Siv;

// These docs get translated to JavaScript JSDoc, so they may not always make sense in Rust (e.g.
// there is no `fn free` here, but in JS there will be a method with that name).
/// Instantiate this class with a key of 256 bits, it then provides access to the `encrypt` and
/// `decrypt` methods.
///
/// Call the `free` method to free any resources before discarding the instance, otherwise you might
/// leak WASM memory.
#[wasm_bindgen]
pub struct Cipher(Algorithm);

#[wasm_bindgen]
impl Cipher {
    #[wasm_bindgen(constructor)]
    pub fn new(key: &[u8]) -> Result<Cipher, JsError> {
        Algorithm::new_from_slice(key)
            .map(Self)
            .map_err(|_| JsError::new("invalid key length"))
    }

    /// Encrypt the given `plaintext` with the given associated data.
    pub fn encrypt(
        &mut self,
        #[wasm_bindgen(param_description = "associated data that will not be encrypted, but \
                                            will be covered by authenticity protection")]
        aad: &[u8],
        #[wasm_bindgen(js_name = "plaintext", param_description = "the plaintext to encrypt")]
        mut buffer: Vec<u8>,
    ) -> Result<Vec<u8>, JsError> {
        self.0
            .encrypt_in_place([aad], &mut buffer)
            .map_err(|_| JsError::new("error while encrypting"))?;
        Ok(buffer)
    }

    /// Decrypt the given `ciphertext` with the given associated data.
    pub fn decrypt(
        &mut self,
        #[wasm_bindgen(
            param_description = "associated data as used during encryption to ensure authenticity"
        )]
        aad: &[u8],
        #[wasm_bindgen(
            js_name = "ciphertext",
            param_description = "the ciphertext to decrypt"
        )]
        mut buffer: Vec<u8>,
    ) -> Result<Vec<u8>, JsError> {
        self.0
            .decrypt_in_place([aad], &mut buffer)
            .map_err(|_| JsError::new("error while decrypting"))?;
        Ok(buffer)
    }
}

// When the `console_error_panic_hook` feature is enabled use `console_error_panic_hook` to make
// sure we get better error messages on panic. By the way, our code shouldn't panic. ;-)
#[cfg(feature = "console_error_panic_hook")]
#[wasm_bindgen(start, skip_typescript)]
pub fn set_panic_hook() {
    // When the `console_error_panic_hook` feature is enabled, we can call the
    // `set_panic_hook` function at least once during initialization, and then
    // we will get better error messages if our code ever panics.
    //
    // For more details see
    // https://github.com/rustwasm/console_error_panic_hook#readme
    console_error_panic_hook::set_once();
}
