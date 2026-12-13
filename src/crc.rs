const fn make_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 {
                0xEDB8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
            k += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
}

static TABLE: [u32; 256] = make_table();

pub struct Crc32 {
    register: u32,
}

impl Crc32 {
    pub fn new() -> Self {
        Self {
            register: 0xFFFF_FFFF,
        }
    }

    pub fn process(&mut self, byte: u8) -> u32 {
        self.register =
            TABLE[((self.register ^ byte as u32) & 0xFF) as usize] ^ (self.register >> 8);
        self.register
    }
}

pub fn checksum(data: &[u8]) -> u32 {
    let mut crc = Crc32::new();
    for &b in data {
        crc.process(b);
    }
    crc.register ^ 0xFFFF_FFFF
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standard_check_value() {
        assert_eq!(checksum(b"123456789"), 0xCBF4_3926);
    }
}
