use aes_siv::{siv::Aes128Siv, KeyInit};
use wasm_bindgen::prelude::*;

// When the `wee_alloc` feature is enabled, use `wee_alloc` as the global
// allocator.
#[cfg(feature = "wee_alloc")]
#[global_allocator]
static ALLOC: wee_alloc::WeeAlloc = wee_alloc::WeeAlloc::INIT;

// When the `console_error_panic_hook` feature is enabled use `console_error_panic_hook` to make sure we get
// better error messages on panic. By the way, our code shouldn't panic. ;-)
/// @internal
#[cfg(feature = "console_error_panic_hook")]
#[wasm_bindgen(start)]
pub fn set_panic_hook() {
    // When the `console_error_panic_hook` feature is enabled, we can call the
    // `set_panic_hook` function at least once during initialization, and then
    // we will get better error messages if our code ever panics.
    //
    // For more details see
    // https://github.com/rustwasm/console_error_panic_hook#readme
    console_error_panic_hook::set_once();
}

/// Instantiate this class with a key of 256 bits, it then provides access to the `encrypt` and `decrypt` methods.
#[wasm_bindgen]
pub struct Cipher {
    // Note that the chosen key-size here (128 in this case) must be half the size of the key that is passed to the constructor.
    siv: Aes128Siv,
}

#[wasm_bindgen]
impl Cipher {
    #[wasm_bindgen(constructor)]
    pub fn new(key: &[u8]) -> Result<Cipher, JsError> {
        if key.len() != 256 / 8 {
            return Err(JsError::new("invalid key length"));
        }
        let siv = Aes128Siv::new_from_slice(key).unwrap();
        Ok(Self { siv })
    }

    /// Encrypt the given `plaintext` with the given associated context.
    pub fn encrypt(&mut self, context: &[u8], plaintext: Vec<u8>) -> Result<Vec<u8>, JsError> {
        let mut buffer = plaintext;
        match self.siv.encrypt_in_place([context], &mut buffer) {
            Err(_) => Err(JsError::new("error while encrypting")),
            Ok(_) => Ok(buffer),
        }
    }

    /// Encrypt the given `ciphertext` with the given associated context.
    pub fn decrypt(&mut self, context: &[u8], ciphertext: Vec<u8>) -> Result<Vec<u8>, JsError> {
        let mut buffer = ciphertext;
        match self.siv.decrypt_in_place([context], &mut buffer) {
            Err(_) => Err(JsError::new("error while decrypting")),
            Ok(_) => Ok(buffer),
        }
    }
}
