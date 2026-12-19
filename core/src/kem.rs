//! FrodoKEM-976-SHAKE (salted, ISO/IEC 18033-2 amendment variant) wrapper.
//!
//! TzEL uses an unstructured-LWE KEM for both memo encryption (`ek_v`) and
//! fuzzy detection (`ek_d`). All randomness is supplied explicitly so that
//! key generation and encapsulation are reproducible across the Rust and
//! OCaml implementations:
//!
//! - key generation consumes `KEM_KEYGEN_SEED_BYTES` bytes laid out as
//!   `s (24) || seedSE (48) || z (16)`, exactly the single `randombytes`
//!   draw made by the FrodoKEM reference implementation;
//! - encapsulation consumes `mu (24) || salt (48)`, which TzEL expands from
//!   a 32-byte ephemeral with domain-separated BLAKE2s (see
//!   [`expand_encaps_coins`]).

use frodo_kem::{Algorithm, Ciphertext, DecryptionKey, EncryptionKey};
use rand_core_010::{TryCryptoRng, TryRng};
use zeroize::Zeroize;

use crate::{felt_tag, hash_two, F};

const ALG: Algorithm = Algorithm::FrodoKem976Shake;

pub const KEM_ALGORITHM_NAME: &str = "FrodoKEM-976-SHAKE";
pub const KEM_ENCAPSULATION_KEY_BYTES: usize = 15_632;
pub const KEM_DECAPSULATION_KEY_BYTES: usize = 31_296;
pub const KEM_CIPHERTEXT_BYTES: usize = 15_792;
pub const KEM_SHARED_SECRET_BYTES: usize = 24;
/// `s (24) || seedSE (48) || z (16)`.
pub const KEM_KEYGEN_SEED_BYTES: usize = 88;
const KEM_MU_BYTES: usize = 24;
const KEM_SALT_BYTES: usize = 48;
/// `mu (24) || salt (48)`.
pub const KEM_ENCAPS_COINS_BYTES: usize = KEM_MU_BYTES + KEM_SALT_BYTES;

/// Bytes taken from each 251-bit BLAKE2s output when expanding seeds. The
/// top byte of a felt-reduced hash is masked, so only whole, uniformly
/// random leading bytes are used.
const EXPAND_CHUNK: usize = 24;

/// Replays a fixed byte string as an RNG. FrodoKEM draws all of its
/// randomness in one `fill_bytes` call, so the buffer must be consumed
/// exactly; anything else is a programming error.
struct FixedBytes<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl TryRng for FixedBytes<'_> {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut b = [0u8; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut b = [0u8; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        let end = self.pos + dst.len();
        assert!(
            end <= self.bytes.len(),
            "FrodoKEM requested more randomness than supplied"
        );
        dst.copy_from_slice(&self.bytes[self.pos..end]);
        self.pos = end;
        Ok(())
    }
}

impl TryCryptoRng for FixedBytes<'_> {}

/// FrodoKEM encapsulation (public) key.
#[derive(Clone)]
pub struct Ek(EncryptionKey);

impl PartialEq for Ek {
    fn eq(&self, other: &Self) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}

impl Eq for Ek {}

impl core::fmt::Debug for Ek {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Ek({}..)", hex::encode(&self.as_bytes()[..8]))
    }
}

/// FrodoKEM decapsulation (secret) key.
#[derive(Clone)]
pub struct Dk(DecryptionKey);

impl core::fmt::Debug for Dk {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Dk(<redacted>)")
    }
}

impl Ek {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() != KEM_ENCAPSULATION_KEY_BYTES {
            return Err(format!(
                "bad {KEM_ALGORITHM_NAME} encapsulation key length: got {}, expected {}",
                bytes.len(),
                KEM_ENCAPSULATION_KEY_BYTES
            ));
        }
        EncryptionKey::from_bytes(ALG, bytes)
            .map(Self)
            .map_err(|e| format!("invalid {KEM_ALGORITHM_NAME} encapsulation key: {e}"))
    }

    pub fn as_bytes(&self) -> &[u8] {
        self.0.value()
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        self.as_bytes().to_vec()
    }

    /// Deterministic encapsulation from explicit `mu || salt` coins.
    /// Returns `(ciphertext, shared_secret)`.
    pub fn encapsulate_with_coins(
        &self,
        coins: &[u8; KEM_ENCAPS_COINS_BYTES],
    ) -> (Vec<u8>, [u8; KEM_SHARED_SECRET_BYTES]) {
        let (ct, ss) = ALG
            .encapsulate(&self.0, &coins[..KEM_MU_BYTES], &coins[KEM_MU_BYTES..])
            .expect("FrodoKEM encapsulation with well-sized inputs is infallible");
        let mut out = [0u8; KEM_SHARED_SECRET_BYTES];
        out.copy_from_slice(ss.value());
        (ct.value().to_vec(), out)
    }

    /// Deterministic encapsulation from a 32-byte ephemeral, expanded to
    /// `mu || salt` with [`expand_encaps_coins`].
    pub fn encapsulate_deterministic(
        &self,
        ephemeral: &[u8; 32],
    ) -> (Vec<u8>, [u8; KEM_SHARED_SECRET_BYTES]) {
        let mut coins = expand_encaps_coins(ephemeral);
        let out = self.encapsulate_with_coins(&coins);
        coins.zeroize();
        out
    }
}

impl Dk {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() != KEM_DECAPSULATION_KEY_BYTES {
            return Err(format!(
                "bad {KEM_ALGORITHM_NAME} decapsulation key length: got {}, expected {}",
                bytes.len(),
                KEM_DECAPSULATION_KEY_BYTES
            ));
        }
        DecryptionKey::from_bytes(ALG, bytes)
            .map(Self)
            .map_err(|e| format!("invalid {KEM_ALGORITHM_NAME} decapsulation key: {e}"))
    }

    pub fn as_bytes(&self) -> &[u8] {
        self.0.value()
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        self.as_bytes().to_vec()
    }

    pub fn encapsulation_key(&self) -> Ek {
        Ek(ALG.encryption_key_from_decryption_key(&self.0))
    }

    /// Decapsulate. FrodoKEM uses implicit rejection: any correctly sized
    /// ciphertext yields a shared secret (pseudo-random when the
    /// ciphertext is invalid). Returns `None` only for a wrong length.
    pub fn decapsulate(&self, ct: &[u8]) -> Option<[u8; KEM_SHARED_SECRET_BYTES]> {
        if ct.len() != KEM_CIPHERTEXT_BYTES {
            return None;
        }
        let ct = Ciphertext::from_bytes(ALG, ct).ok()?;
        let (ss, mut mu) = ALG.decapsulate(&self.0, &ct).ok()?;
        mu.zeroize();
        let mut out = [0u8; KEM_SHARED_SECRET_BYTES];
        out.copy_from_slice(ss.value());
        Some(out)
    }
}

/// Deterministic key generation from `s || seedSE || z`.
pub fn kem_keygen_from_seed(seed: &[u8; KEM_KEYGEN_SEED_BYTES]) -> (Ek, Dk) {
    let mut rng = FixedBytes {
        bytes: seed,
        pos: 0,
    };
    let (ek, dk) = ALG.generate_keypair(&mut rng);
    debug_assert_eq!(rng.pos, KEM_KEYGEN_SEED_BYTES);
    (Ek(ek), Dk(dk))
}

/// Fill `out` with consecutive `EXPAND_CHUNK`-byte prefixes of
/// `H(felt_tag(prefix || i), input)` for i = 1, 2, ...
fn expand(prefix: &[u8], input: &F, out: &mut [u8]) {
    for (i, chunk) in out.chunks_mut(EXPAND_CHUNK).enumerate() {
        let mut tag = prefix.to_vec();
        tag.push(b'1' + i as u8);
        let h = hash_two(&felt_tag(&tag), input);
        chunk.copy_from_slice(&h[..chunk.len()]);
    }
}

/// Expand a per-address base secret into FrodoKEM keygen randomness.
/// `prefix` is `b"frodo-v"` (viewing) or `b"frodo-d"` (detection).
pub(crate) fn expand_keygen_seed(prefix: &[u8], base: &F) -> [u8; KEM_KEYGEN_SEED_BYTES] {
    let mut out = [0u8; KEM_KEYGEN_SEED_BYTES];
    expand(prefix, base, &mut out);
    out
}

/// Expand a 32-byte encapsulation ephemeral into `mu (24) || salt (48)`:
///   mu   = H(tag "frodo-e1", eph)[..24]
///   salt = H(tag "frodo-e2", eph)[..24] || H(tag "frodo-e3", eph)[..24]
pub fn expand_encaps_coins(ephemeral: &[u8; 32]) -> [u8; KEM_ENCAPS_COINS_BYTES] {
    let mut out = [0u8; KEM_ENCAPS_COINS_BYTES];
    expand(b"frodo-e", ephemeral, &mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_match_constants() {
        let (ek, dk) = kem_keygen_from_seed(&[7u8; KEM_KEYGEN_SEED_BYTES]);
        assert_eq!(ek.as_bytes().len(), KEM_ENCAPSULATION_KEY_BYTES);
        assert_eq!(dk.as_bytes().len(), KEM_DECAPSULATION_KEY_BYTES);
        let (ct, _) = ek.encapsulate_deterministic(&[1u8; 32]);
        assert_eq!(ct.len(), KEM_CIPHERTEXT_BYTES);
    }

    #[test]
    fn keygen_and_encaps_are_deterministic_and_roundtrip() {
        let seed = [3u8; KEM_KEYGEN_SEED_BYTES];
        let (ek1, dk1) = kem_keygen_from_seed(&seed);
        let (ek2, dk2) = kem_keygen_from_seed(&seed);
        assert_eq!(ek1, ek2);
        assert_eq!(dk1.as_bytes(), dk2.as_bytes());
        assert_eq!(dk1.encapsulation_key(), ek1);

        let (ct1, ss1) = ek1.encapsulate_deterministic(&[9u8; 32]);
        let (ct2, ss2) = ek1.encapsulate_deterministic(&[9u8; 32]);
        assert_eq!(ct1, ct2);
        assert_eq!(ss1, ss2);
        assert_eq!(dk1.decapsulate(&ct1), Some(ss1));

        let (ct3, _) = ek1.encapsulate_deterministic(&[10u8; 32]);
        assert_ne!(ct1, ct3);
    }

    #[test]
    fn implicit_rejection_yields_unrelated_secret() {
        let (ek, dk) = kem_keygen_from_seed(&[5u8; KEM_KEYGEN_SEED_BYTES]);
        let (mut ct, ss) = ek.encapsulate_deterministic(&[2u8; 32]);
        ct[100] ^= 1;
        let bad = dk
            .decapsulate(&ct)
            .expect("well-sized ciphertext decapsulates");
        assert_ne!(bad, ss);
        assert_eq!(dk.decapsulate(&ct[1..]), None);
    }

    /// First three entries of the official FrodoKEM-976-SHAKE KAT file
    /// (`PQCkemKAT_31296_shake.rsp` from microsoft/PQCrypto-LWEKE). The
    /// keygen and encapsulation randomness below are the outputs of the
    /// KAT's AES-256 CTR-DRBG for each entry's seed; the large pk/sk/ct
    /// values are pinned by unkeyed BLAKE2s-256 digests. All 100 entries
    /// were checked when this wrapper was introduced.
    #[test]
    fn matches_official_kat_vectors() {
        struct Kat {
            keygen: &'static str,
            coins: &'static str,
            pk_b2s: &'static str,
            sk_b2s: &'static str,
            ct_b2s: &'static str,
            ss: &'static str,
        }
        let kats = [
            Kat {
                keygen: "7c9935a0b07694aa0c6d10e4db6b1add2fd81a25ccb148032dcd739936737f2db505d7cfad1b497499323c8686325e4792f267aafa3f87ca60d01cb54f29202a3e784ccb7ebcdcfd45542b7f6af778742e0f4479175084aa",
                coins: "ee716762c15e3b72aa7650a63b9a510040b03c0fe70475c0463bbc45a0ba5b7980dd46eef82fb062035077d042f306bb6391040e0dd965f1fda9d183ca9fccb48fc010b184ab0033",
                pk_b2s: "acc7ceb38b651bad0006b605255a10441a52c94fd0db9e0e6a595e0067ff829c",
                sk_b2s: "f0a9ded6219b4846b3b023e6327a86f83008e806bf0a6e2966c0c247a8c049cc",
                ct_b2s: "dee7835d1023f72b8825070723129c9dc2e8c1c075477b4208c2ed41e906834a",
                ss: "5b6e5a69a3d5f8e75eea3a6e95595ed0278da55b8b373142",
            },
            Kat {
                keygen: "d60b93492a1d8c1c7ba6fc0b733137f3406cee8110a93f170e7a78658af326d9588522d326e7f105f11c4e8d97e119e193af42dc28409f4f7572ada538b52c1f3d5002e4ee109bf1180b888e06209ca3d0117516617f46b3",
                coins: "1b173c1d5cd430851e4e35b198537f51b3fd7ae44ebea860f024d6ad7d4cd4ccfd202fe068b9326f0cff10230dd79662547f323ecd60b0bd38719903747a73609652a98ce7e84973",
                pk_b2s: "e0eead29036f53d1a560cea1b2a89fc1d2c2b4c7781bda4df131fd07a1870a4b",
                sk_b2s: "c7b0db9557e4409d86e4075424fe7ae133289cdaae2ac828bf7f797ab0ab04d3",
                ct_b2s: "cf6dc7ac288e20d30269205ec49b5841bbb703b3236230defaaa715b6b3cce13",
                ss: "42955e28b1a8b344bb274b50f579724f18d343c77254e5c1",
            },
            Kat {
                keygen: "4b622de1350119c45a9f2e2ef3dc5df50a759d138cdfbd64c81cc7cc2f513345d5a45a4ced06403c5557e87113cb30ea3dc2f39481734de9e18bcbfbecc6719f137746e7455652af6fb764833242f064faaadd993b49fe63",
                coins: "f083b6f2b057e36504c6281ee1a2c283819fb30d2d375ce73127d82fbdde795a88b19fdf32452f88979c1d9350c56fd4a36ec665d29fa6fc191b9f98cf3a65fd6a93acb8088c9d07",
                pk_b2s: "2780b1c80e69231ef1b8dfe164c0ba8545ef5a37afa307fd8a9c0e49ce64444c",
                sk_b2s: "d25323f8e22d3d71e809e652fec33182c425ca726990aa24e0de94a87fdf0d51",
                ct_b2s: "bc57885a463993eecb24cbe86cdb663a1b9000f2a7995127a2b896d4b370131f",
                ss: "51c991e2a4a25b9b6cfc14ee318c2c83acc74121764254f0",
            },
        ];
        let b2s = |b: &[u8]| blake2s_simd::blake2s(b).to_hex().to_string();
        for kat in kats {
            let keygen: [u8; KEM_KEYGEN_SEED_BYTES] =
                hex::decode(kat.keygen).unwrap().try_into().unwrap();
            let coins: [u8; KEM_ENCAPS_COINS_BYTES] =
                hex::decode(kat.coins).unwrap().try_into().unwrap();
            let (ek, dk) = kem_keygen_from_seed(&keygen);
            let (ct, ss) = ek.encapsulate_with_coins(&coins);
            assert_eq!(b2s(ek.as_bytes()), kat.pk_b2s);
            assert_eq!(b2s(dk.as_bytes()), kat.sk_b2s);
            assert_eq!(b2s(&ct), kat.ct_b2s);
            assert_eq!(hex::encode(ss), kat.ss);
            assert_eq!(dk.decapsulate(&ct), Some(ss));
        }
    }

    #[test]
    fn key_roundtrip_through_bytes() {
        let (ek, dk) = kem_keygen_from_seed(&[11u8; KEM_KEYGEN_SEED_BYTES]);
        let ek2 = Ek::from_bytes(ek.as_bytes()).unwrap();
        let dk2 = Dk::from_bytes(dk.as_bytes()).unwrap();
        assert_eq!(ek, ek2);
        let (ct, ss) = ek2.encapsulate_deterministic(&[4u8; 32]);
        assert_eq!(dk2.decapsulate(&ct), Some(ss));
        assert!(Ek::from_bytes(&ek.as_bytes()[1..]).is_err());
    }
}
