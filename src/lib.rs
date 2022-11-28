use aes_siv::{siv::Aes128Siv, KeyInit, KeySizeUser};
use wasm_bindgen::prelude::*;

// The chosen algorithm (AES-CMAC-SIV with a 128-bit key). Note that the chosen key-size here (128 in this case) must
// be half the size of the key that is passed to the constructor of Cipher. In other words, the key to `Cipher` must
// be 256-bit long.
type Algorithm = Aes128Siv;

// These docs get translated to JavaScript JSDoc, so they may not always make sense in Rust (e.g. there is no `fn free`
// here, but in JS there will be a method with that name).
/// Instantiate this class with a key of 256 bits, it then provides access to the `encrypt` and `decrypt` methods.
///
/// Call the `free` method to free any resources before discarding the instance, otherwise you might leak WASM memory.
#[wasm_bindgen]
pub struct Cipher {
    siv: Algorithm,
}

#[wasm_bindgen]
impl Cipher {
    #[wasm_bindgen(constructor)]
    pub fn new(key: &[u8]) -> Result<Cipher, JsError> {
        if key.len() != <Algorithm as KeySizeUser>::key_size() {
            return Err(JsError::new("invalid key length"));
        }
        let siv = Aes128Siv::new_from_slice(key).unwrap();
        Ok(Self { siv })
    }

    /// Encrypt the given `plaintext` with the given associated context.
    pub fn encrypt(&mut self, context: &[u8], plaintext: Vec<u8>) -> Result<Vec<u8>, JsError> {
        let mut buffer = plaintext;
        self.siv
            .encrypt_in_place([context], &mut buffer)
            .map_err(|_| JsError::new("error while encrypting"))?;
        Ok(buffer)
    }

    /// Encrypt the given `ciphertext` with the given associated context.
    pub fn decrypt(&mut self, context: &[u8], ciphertext: Vec<u8>) -> Result<Vec<u8>, JsError> {
        let mut buffer = ciphertext;
        self.siv
            .decrypt_in_place([context], &mut buffer)
            .map_err(|_| JsError::new("error while decrypting"))?;
        Ok(buffer)
    }
}

// When the `wee_alloc` feature is enabled, use `wee_alloc` as the global
// allocator.
#[cfg(feature = "wee_alloc")]
#[global_allocator]
static ALLOC: wee_alloc::WeeAlloc = wee_alloc::WeeAlloc::INIT;

// When the `console_error_panic_hook` feature is enabled use `console_error_panic_hook` to make sure we get
// better error messages on panic. By the way, our code shouldn't panic. ;-)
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
