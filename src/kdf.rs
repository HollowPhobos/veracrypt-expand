use anyhow::{Result, anyhow};
use digest::{Digest, block_api::BlockSizeUser};
use hmac::SimpleHmac;
use zeroize::Zeroizing;

pub const DERIVED_KEY_SIZE: usize = 192;

pub const MAX_PIM: u32 = 2_147_468;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Prf {
    Sha512,
    Whirlpool,
    Sha256,
    Blake2s,
    Streebog,
    Argon2id,
}

pub const ALL: [Prf; 6] = [
    Prf::Sha512,
    Prf::Whirlpool,
    Prf::Sha256,
    Prf::Blake2s,
    Prf::Streebog,
    Prf::Argon2id,
];

impl Prf {
    pub fn name(self) -> &'static str {
        match self {
            Prf::Sha512 => "SHA-512",
            Prf::Whirlpool => "Whirlpool",
            Prf::Sha256 => "SHA-256",
            Prf::Blake2s => "BLAKE2s-256",
            Prf::Streebog => "Streebog",
            Prf::Argon2id => "Argon2id",
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        let norm: String = s
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .collect::<String>()
            .to_lowercase();
        Ok(match norm.as_str() {
            "sha512" => Prf::Sha512,
            "whirlpool" => Prf::Whirlpool,
            "sha256" => Prf::Sha256,
            "blake2s" | "blake2s256" => Prf::Blake2s,
            "streebog" => Prf::Streebog,
            "argon2" | "argon2id" => Prf::Argon2id,
            _ => {
                return Err(anyhow!(
                    "unknown hash/KDF '{s}' (sha512, whirlpool, sha256, blake2s, streebog, argon2id)"
                ));
            }
        })
    }

    pub fn derive(self, password: &[u8], salt: &[u8], pim: u32) -> Result<Zeroizing<Vec<u8>>> {
        if pim > MAX_PIM {
            return Err(anyhow!(
                "PIM {pim} exceeds VeraCrypt's maximum of {MAX_PIM}"
            ));
        }
        let mut out = Zeroizing::new(vec![0u8; DERIVED_KEY_SIZE]);
        let rounds = if pim == 0 {
            500_000
        } else {
            15_000 + pim * 1000
        };
        match self {
            Prf::Sha512 => pbkdf2_hmac::<sha2::Sha512>(password, salt, rounds, &mut out),
            Prf::Whirlpool => pbkdf2_hmac::<whirlpool::Whirlpool>(password, salt, rounds, &mut out),
            Prf::Sha256 => pbkdf2_hmac::<sha2::Sha256>(password, salt, rounds, &mut out),
            Prf::Blake2s => pbkdf2_hmac::<blake2::Blake2s256>(password, salt, rounds, &mut out),
            Prf::Streebog => pbkdf2_hmac::<streebog::Streebog512>(password, salt, rounds, &mut out),
            Prf::Argon2id => {
                let (memory_kib, iterations) = argon2_params(pim);
                let params = argon2::Params::new(memory_kib, iterations, 1, Some(DERIVED_KEY_SIZE))
                    .map_err(|e| anyhow!("Argon2id parameters: {e}"))?;
                argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
                    .hash_password_into(password, salt, &mut out)
                    .map_err(|e| anyhow!("Argon2id: {e}"))?;
            }
        }
        Ok(out)
    }
}

fn pbkdf2_hmac<D: Digest + BlockSizeUser + Clone>(
    password: &[u8],
    salt: &[u8],
    rounds: u32,
    out: &mut [u8],
) {
    pbkdf2::pbkdf2::<SimpleHmac<D>>(password, salt, rounds, out)
        .expect("HMAC accepts keys of any length");
}

fn argon2_params(pim: u32) -> (u32, u32) {
    let pim = if pim == 0 { 12 } else { pim };
    let memory_mib = (64 + (pim - 1) * 32).min(1024);
    let iterations = if pim <= 31 {
        3 + (pim - 1) / 3
    } else {
        13 + (pim - 31)
    };
    (memory_mib * 1024, iterations)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn argon2_params_match_veracrypt_examples() {
        assert_eq!(argon2_params(0), (416 * 1024, 6));
        assert_eq!(argon2_params(12), (416 * 1024, 6));
        assert_eq!(argon2_params(31), (1024 * 1024, 13));
        assert_eq!(argon2_params(32), (1024 * 1024, 14));
    }

    #[test]
    fn pbkdf2_sha256_known_vector() {
        let mut out = [0u8; 32];
        pbkdf2_hmac::<sha2::Sha256>(b"password", b"salt", 2, &mut out);
        assert_eq!(out[..8], [0xae, 0x4d, 0x0c, 0x95, 0xaf, 0x6b, 0x46, 0xd3]);
    }
}
