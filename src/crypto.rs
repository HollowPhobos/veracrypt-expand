use cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};

pub const DATA_UNIT_SIZE: usize = 512;
const BLOCK_SIZE: usize = 16;
pub const CIPHER_KEY_SIZE: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CipherId {
    Aes,
    Serpent,
    Twofish,
    Camellia,
    Kuznyechik,
}

enum Cipher {
    Aes(Box<aes::Aes256>),
    Serpent(Box<serpent::Serpent>),
    Twofish(Box<twofish::Twofish>),
    Camellia(Box<camellia::Camellia256>),
    Kuznyechik(Box<kuznyechik::Kuznyechik>),
}

macro_rules! dispatch {
    ($self:expr, $c:ident => $body:expr) => {
        match $self {
            Cipher::Aes($c) => $body,
            Cipher::Serpent($c) => $body,
            Cipher::Twofish($c) => $body,
            Cipher::Camellia($c) => $body,
            Cipher::Kuznyechik($c) => $body,
        }
    };
}

impl Cipher {
    fn new(id: CipherId, key: &[u8]) -> Self {
        const MSG: &str = "32-byte key is valid for every supported cipher";
        match id {
            CipherId::Aes => Cipher::Aes(Box::new(aes::Aes256::new_from_slice(key).expect(MSG))),
            CipherId::Serpent => {
                Cipher::Serpent(Box::new(serpent::Serpent::new_from_slice(key).expect(MSG)))
            }
            CipherId::Twofish => {
                Cipher::Twofish(Box::new(twofish::Twofish::new_from_slice(key).expect(MSG)))
            }
            CipherId::Camellia => Cipher::Camellia(Box::new(
                camellia::Camellia256::new_from_slice(key).expect(MSG),
            )),
            CipherId::Kuznyechik => Cipher::Kuznyechik(Box::new(
                kuznyechik::Kuznyechik::new_from_slice(key).expect(MSG),
            )),
        }
    }

    fn encrypt(&self, block: &mut [u8]) {
        dispatch!(self, c => c.encrypt_block(block.try_into().expect("16-byte block")))
    }

    fn decrypt(&self, block: &mut [u8]) {
        dispatch!(self, c => c.decrypt_block(block.try_into().expect("16-byte block")))
    }
}

pub struct Algorithm {
    pub name: &'static str,
    pub ciphers: &'static [CipherId],
}

impl Algorithm {
    pub fn key_size(&self) -> usize {
        self.ciphers.len() * CIPHER_KEY_SIZE
    }
}

use CipherId::*;

pub static ALGORITHMS: &[Algorithm] = &[
    Algorithm {
        name: "AES",
        ciphers: &[Aes],
    },
    Algorithm {
        name: "Serpent",
        ciphers: &[Serpent],
    },
    Algorithm {
        name: "Twofish",
        ciphers: &[Twofish],
    },
    Algorithm {
        name: "Camellia",
        ciphers: &[Camellia],
    },
    Algorithm {
        name: "Kuznyechik",
        ciphers: &[Kuznyechik],
    },
    Algorithm {
        name: "AES-Twofish",
        ciphers: &[Twofish, Aes],
    },
    Algorithm {
        name: "AES-Twofish-Serpent",
        ciphers: &[Serpent, Twofish, Aes],
    },
    Algorithm {
        name: "Camellia-Kuznyechik",
        ciphers: &[Kuznyechik, Camellia],
    },
    Algorithm {
        name: "Camellia-Serpent",
        ciphers: &[Serpent, Camellia],
    },
    Algorithm {
        name: "Kuznyechik-AES",
        ciphers: &[Aes, Kuznyechik],
    },
    Algorithm {
        name: "Kuznyechik-Serpent-Camellia",
        ciphers: &[Camellia, Serpent, Kuznyechik],
    },
    Algorithm {
        name: "Kuznyechik-Twofish",
        ciphers: &[Twofish, Kuznyechik],
    },
    Algorithm {
        name: "Serpent-AES",
        ciphers: &[Aes, Serpent],
    },
    Algorithm {
        name: "Serpent-Twofish-AES",
        ciphers: &[Aes, Twofish, Serpent],
    },
    Algorithm {
        name: "Twofish-Serpent",
        ciphers: &[Serpent, Twofish],
    },
];

pub struct Xts {
    layers: Vec<(Cipher, Cipher)>,
}

impl Xts {
    pub fn new(algorithm: &Algorithm, key: &[u8]) -> Self {
        let ks = algorithm.key_size();
        assert!(
            key.len() >= 2 * ks,
            "XTS key too short for {}",
            algorithm.name
        );
        let layers = algorithm
            .ciphers
            .iter()
            .enumerate()
            .map(|(i, &id)| {
                let off = i * CIPHER_KEY_SIZE;
                (
                    Cipher::new(id, &key[off..off + CIPHER_KEY_SIZE]),
                    Cipher::new(id, &key[ks + off..ks + off + CIPHER_KEY_SIZE]),
                )
            })
            .collect();
        Self { layers }
    }

    pub fn encrypt(&self, buf: &mut [u8], first_unit: u64) {
        for (primary, secondary) in &self.layers {
            xts_layer(primary, secondary, buf, first_unit, true);
        }
    }

    pub fn decrypt(&self, buf: &mut [u8], first_unit: u64) {
        for (primary, secondary) in self.layers.iter().rev() {
            xts_layer(primary, secondary, buf, first_unit, false);
        }
    }
}

fn xts_layer(primary: &Cipher, secondary: &Cipher, buf: &mut [u8], first_unit: u64, encrypt: bool) {
    assert!(
        buf.len().is_multiple_of(BLOCK_SIZE),
        "XTS buffer must be a multiple of 16 bytes"
    );
    for (i, unit) in buf.chunks_mut(DATA_UNIT_SIZE).enumerate() {
        let mut tweak = [0u8; BLOCK_SIZE];
        tweak[..8].copy_from_slice(&(first_unit + i as u64).to_le_bytes());
        secondary.encrypt(&mut tweak);

        for block in unit.chunks_mut(BLOCK_SIZE) {
            xor(block, &tweak);
            if encrypt {
                primary.encrypt(block);
            } else {
                primary.decrypt(block);
            }
            xor(block, &tweak);
            gf_double(&mut tweak);
        }
    }
}

fn xor(block: &mut [u8], tweak: &[u8; BLOCK_SIZE]) {
    for (b, t) in block.iter_mut().zip(tweak) {
        *b ^= t;
    }
}

fn gf_double(tweak: &mut [u8; BLOCK_SIZE]) {
    let v = u128::from_le_bytes(*tweak);
    let carry = (v >> 127) as u8;
    let mut out = (v << 1).to_le_bytes();
    out[0] ^= 0x87 * carry;
    *tweak = out;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xts_aes256_ieee_vector_10() {
        let k1 = hex("2718281828459045235360287471352662497757247093699959574966967627");
        let k2 = hex("3141592653589793238462643383279502884197169399375105820974944592");
        let key: Vec<u8> = k1.iter().chain(k2.iter()).copied().collect();
        let xts = Xts::new(&ALGORITHMS[0], &key);

        let mut buf: Vec<u8> = (0..512).map(|i| i as u8).collect();
        xts.encrypt(&mut buf, 0xff);
        assert_eq!(
            &buf[..32],
            &hex("1c3b3a102f770386e4836c99e370cf9bea00803f5e482357a4ae12d414a3e63b")[..]
        );

        xts.decrypt(&mut buf, 0xff);
        assert!(buf.iter().enumerate().all(|(i, &b)| b == i as u8));
    }

    #[test]
    fn cascade_round_trip() {
        let key: Vec<u8> = (0..192).map(|i| (i * 7) as u8).collect();
        for alg in ALGORITHMS {
            let xts = Xts::new(alg, &key);
            let mut buf = [0x5au8; 448];
            xts.encrypt(&mut buf, 0);
            assert_ne!(buf, [0x5au8; 448], "{}", alg.name);
            xts.decrypt(&mut buf, 0);
            assert_eq!(buf, [0x5au8; 448], "{}", alg.name);
        }
    }

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }
}
