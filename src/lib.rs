use aes_siv::{KeyInit, siv::Aes128Siv};
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

// The chosen algorithm (AES-CMAC-SIV with a 128-bit key). Note that the chosen key-size here (128
// in this case) must be half the size of the key that is passed to the constructor of Cipher. In
// other words, the key to `Cipher` must be 256-bit long.
type Algorithm = Aes128Siv;

// Compile-time guard ensuring Cargo feature unification enables `zeroize` across the exact `aes`
// and `cmac` versions composed inside `aes_siv::siv::Aes128Siv`. In `cmac 0.8.0` / `digest 0.11.3`,
// outer `cmac::Cmac<C>` omits `ZeroizeOnDrop`, so we assert on both of its fields (`CmacCore` and
// `Buffer`) alongside `aes::Aes128` and `Algorithm`.
const _: () = {
    trait SameType<T> {}
    impl<T> SameType<T> for T {}

    const fn assert_same_type<A: SameType<B>, B>() {}
    const fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}

    assert_same_type::<Algorithm, aes_siv::siv::Siv<aes::Aes128, cmac::Cmac<aes::Aes128>>>();
    assert_zeroize_on_drop::<aes::Aes128>();
    assert_zeroize_on_drop::<cmac::block_api::CmacCore<aes::Aes128>>();
    assert_zeroize_on_drop::<cmac::digest::block_api::Buffer<cmac::block_api::CmacCore<aes::Aes128>>>(
    );
    assert_zeroize_on_drop::<Algorithm>();
};

/// Deterministic AES-128-SIV (RFC 5297) cipher backed by a 256-bit (32-byte) `K1 || K2` key.
///
/// Dropping a `Cipher` releases its underlying state and performs best-effort zeroization of its
/// key schedules, CMAC state, and encryption key.
#[wasm_bindgen]
pub struct Cipher(Algorithm);

#[wasm_bindgen]
impl Cipher {
    /// Constructs a `Cipher` from a 32-byte (256-bit) `K1 || K2` key, zeroizing the temporary key buffer on drop.
    #[wasm_bindgen(constructor)]
    pub fn new(key: Vec<u8>) -> Result<Cipher, JsError> {
        let key = Zeroizing::new(key);
        Algorithm::new_from_slice(&key)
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
        buffer
            .try_reserve_exact(aes_siv::siv::IV_SIZE)
            .map_err(|_| JsError::new("error while encrypting"))?;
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

/// Installs `console_error_panic_hook` at WASM module initialization when the optional
/// `console_error_panic_hook` feature is enabled.
#[cfg(feature = "console_error_panic_hook")]
#[wasm_bindgen(start, skip_typescript)]
pub fn set_panic_hook() {
    console_error_panic_hook::set_once();
}
