use anyhow::{Result, bail};
use zeroize::Zeroizing;

use crate::crc;
use crate::crypto::{ALGORITHMS, Algorithm, Xts};
use crate::kdf::Prf;
use crate::log;

pub const HEADER_SIZE: usize = 512;
pub const SALT_SIZE: usize = 64;
const ENCRYPTED_SIZE: usize = HEADER_SIZE - SALT_SIZE;
const MASTER_KEY_AREA: usize = 256;

const OFF_VERSION: usize = 4;
const OFF_REQUIRED_VERSION: usize = 6;
const OFF_KEY_AREA_CRC: usize = 8;
const OFF_HIDDEN_SIZE: usize = 28;
const OFF_VOLUME_SIZE: usize = 36;
const OFF_AREA_START: usize = 44;
const OFF_AREA_LENGTH: usize = 52;
const OFF_FLAGS: usize = 60;
const OFF_SECTOR_SIZE: usize = 64;
const OFF_HEADER_CRC: usize = 188;
const OFF_MASTER_KEYS: usize = 192;

const MIN_VERSION: u16 = 4;
const MAX_VERSION: u16 = 5;

pub const FLAG_SYSTEM_ENCRYPTION: u32 = 0x1;

pub struct Header {
    pub version: u16,
    pub required_program_version: u16,
    pub hidden_volume_size: u64,
    pub volume_size: u64,
    pub encrypted_area_start: u64,
    pub encrypted_area_length: u64,
    pub flags: u32,
    pub sector_size: u32,
    pub master_keys: Zeroizing<[u8; MASTER_KEY_AREA]>,
    pub algorithm: &'static Algorithm,
    pub prf: Prf,
}

impl Header {
    pub fn decrypt(
        raw: &[u8; HEADER_SIZE],
        password: &[u8],
        pim: u32,
        prfs: &[Prf],
    ) -> Result<Option<Header>> {
        let salt = &raw[..SALT_SIZE];
        let results: Vec<Result<Option<Header>>> = std::thread::scope(|s| {
            let handles: Vec<_> = prfs
                .iter()
                .map(|&prf| {
                    s.spawn(move || -> Result<Option<Header>> {
                        let t = std::time::Instant::now();
                        let key = prf.derive(password, salt, pim)?;
                        let found = try_algorithms(raw, &key, prf);
                        log!(
                            "KDF {} took {:.2?}: {}",
                            prf.name(),
                            t.elapsed(),
                            found.as_ref().map_or("no match".to_string(), |h| format!(
                                "decrypts with {}",
                                h.algorithm.name
                            ))
                        );
                        Ok(found)
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().expect("KDF thread panicked"))
                .collect()
        });

        let mut first_error = None;
        for r in results {
            match r {
                Ok(Some(h)) => return Ok(Some(h)),
                Ok(None) => {}
                Err(e) => {
                    first_error.get_or_insert(e);
                }
            }
        }
        match first_error {
            Some(e) => Err(e),
            None => Ok(None),
        }
    }

    pub fn decrypt_with_key(raw: &[u8; HEADER_SIZE], key: &[u8], prf: Prf) -> Option<Header> {
        try_algorithms(raw, key, prf)
    }

    pub fn encrypt(
        &self,
        salt: &[u8; SALT_SIZE],
        header_key: &[u8],
    ) -> Zeroizing<[u8; HEADER_SIZE]> {
        let mut out = Zeroizing::new([0u8; HEADER_SIZE]);
        out[..SALT_SIZE].copy_from_slice(salt);
        let area = &mut out[SALT_SIZE..];

        area[..4].copy_from_slice(b"VERA");
        area[OFF_VERSION..OFF_VERSION + 2].copy_from_slice(&self.version.to_be_bytes());
        area[OFF_REQUIRED_VERSION..OFF_REQUIRED_VERSION + 2]
            .copy_from_slice(&self.required_program_version.to_be_bytes());
        area[OFF_MASTER_KEYS..].copy_from_slice(&self.master_keys[..]);
        let key_crc = crc::checksum(&area[OFF_MASTER_KEYS..]);
        area[OFF_KEY_AREA_CRC..OFF_KEY_AREA_CRC + 4].copy_from_slice(&key_crc.to_be_bytes());
        put_u64(area, OFF_HIDDEN_SIZE, self.hidden_volume_size);
        put_u64(area, OFF_VOLUME_SIZE, self.volume_size);
        put_u64(area, OFF_AREA_START, self.encrypted_area_start);
        put_u64(area, OFF_AREA_LENGTH, self.encrypted_area_length);
        area[OFF_FLAGS..OFF_FLAGS + 4].copy_from_slice(&self.flags.to_be_bytes());
        area[OFF_SECTOR_SIZE..OFF_SECTOR_SIZE + 4].copy_from_slice(&self.sector_size.to_be_bytes());
        let header_crc = crc::checksum(&area[..OFF_HEADER_CRC]);
        area[OFF_HEADER_CRC..OFF_HEADER_CRC + 4].copy_from_slice(&header_crc.to_be_bytes());

        Xts::new(self.algorithm, header_key).encrypt(area, 0);
        out
    }

    pub fn master_key_vulnerable(&self) -> bool {
        let ks = self.algorithm.key_size();
        self.master_keys[..ks] == self.master_keys[ks..2 * ks]
    }
}

fn try_algorithms(raw: &[u8; HEADER_SIZE], key: &[u8], prf: Prf) -> Option<Header> {
    let mut area = Zeroizing::new([0u8; ENCRYPTED_SIZE]);
    for algorithm in ALGORITHMS {
        area.copy_from_slice(&raw[SALT_SIZE..]);
        Xts::new(algorithm, key).decrypt(&mut area[..], 0);
        if let Some(h) = parse(&area[..], algorithm, prf) {
            return Some(h);
        }
    }
    None
}

fn parse(area: &[u8], algorithm: &'static Algorithm, prf: Prf) -> Option<Header> {
    if &area[..4] != b"VERA" {
        return None;
    }
    let version = u16::from_be_bytes(area[OFF_VERSION..OFF_VERSION + 2].try_into().ok()?);
    if version < MIN_VERSION {
        return None;
    }
    let stored_header_crc =
        u32::from_be_bytes(area[OFF_HEADER_CRC..OFF_HEADER_CRC + 4].try_into().ok()?);
    if crc::checksum(&area[..OFF_HEADER_CRC]) != stored_header_crc {
        return None;
    }
    let stored_key_crc = u32::from_be_bytes(
        area[OFF_KEY_AREA_CRC..OFF_KEY_AREA_CRC + 4]
            .try_into()
            .ok()?,
    );
    if crc::checksum(&area[OFF_MASTER_KEYS..]) != stored_key_crc {
        return None;
    }

    let mut master_keys = Zeroizing::new([0u8; MASTER_KEY_AREA]);
    master_keys.copy_from_slice(&area[OFF_MASTER_KEYS..]);

    Some(Header {
        version,
        required_program_version: u16::from_be_bytes(
            area[OFF_REQUIRED_VERSION..OFF_REQUIRED_VERSION + 2]
                .try_into()
                .ok()?,
        ),
        hidden_volume_size: get_u64(area, OFF_HIDDEN_SIZE),
        volume_size: get_u64(area, OFF_VOLUME_SIZE),
        encrypted_area_start: get_u64(area, OFF_AREA_START),
        encrypted_area_length: get_u64(area, OFF_AREA_LENGTH),
        flags: u32::from_be_bytes(area[OFF_FLAGS..OFF_FLAGS + 4].try_into().ok()?),
        sector_size: if version < 5 {
            512
        } else {
            u32::from_be_bytes(area[OFF_SECTOR_SIZE..OFF_SECTOR_SIZE + 4].try_into().ok()?)
        },
        master_keys,
        algorithm,
        prf,
    })
}

impl Header {
    pub fn check_supported(&self) -> Result<()> {
        if self.version > MAX_VERSION {
            bail!(
                "header format version {} is newer than this tool understands",
                self.version
            );
        }
        if !(512..=4096).contains(&self.sector_size) || !self.sector_size.is_multiple_of(512) {
            bail!("invalid sector size {} in header", self.sector_size);
        }
        if self.flags & FLAG_SYSTEM_ENCRYPTION != 0 {
            bail!("this is a system-encryption header; system volumes cannot be expanded");
        }
        if self.hidden_volume_size != 0 {
            bail!("this is a hidden volume; expanding hidden volumes is not supported");
        }
        if self.encrypted_area_start != crate::expand::HEADER_GROUP_SIZE
            || self.encrypted_area_length != self.volume_size
        {
            bail!(
                "the volume is only partly encrypted (area start {}, length {} of {}); \
                 finish in-place encryption first",
                self.encrypted_area_start,
                self.encrypted_area_length,
                self.volume_size
            );
        }
        Ok(())
    }
}

fn get_u64(area: &[u8], off: usize) -> u64 {
    u64::from_be_bytes(area[off..off + 8].try_into().expect("8 bytes"))
}

fn put_u64(area: &mut [u8], off: usize, v: u64) {
    area[off..off + 8].copy_from_slice(&v.to_be_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypt_then_decrypt_with_key() {
        let mut keys = Zeroizing::new([0u8; MASTER_KEY_AREA]);
        for (i, b) in keys.iter_mut().enumerate() {
            *b = i as u8;
        }
        let h = Header {
            version: 5,
            required_program_version: 0x010b,
            hidden_volume_size: 0,
            volume_size: 1 << 20,
            encrypted_area_start: 131072,
            encrypted_area_length: 1 << 20,
            flags: 0,
            sector_size: 512,
            master_keys: keys,
            algorithm: &ALGORITHMS[6],
            prf: Prf::Sha512,
        };
        let header_key = [0x42u8; 192];
        let raw = h.encrypt(&[7u8; SALT_SIZE], &header_key);
        let back = Header::decrypt_with_key(&raw, &header_key, Prf::Sha512).expect("decrypts");
        assert_eq!(back.algorithm.name, "AES-Twofish-Serpent");
        assert_eq!(back.volume_size, 1 << 20);
        assert_eq!(&back.master_keys[..], &h.master_keys[..]);
    }
}
