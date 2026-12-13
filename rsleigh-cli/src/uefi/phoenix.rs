//! Phoenix TrustedCore / Legacy BIOS header, LZHUF decompression, and PCI Option ROM scanner.
//!
//! Ported from REA firmware modules (`ML6/rea`, MIT License).

use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct PciOptionRom {
    pub offset: usize,
    pub size_bytes: usize,
    pub vendor_id: u16,
    pub device_id: u16,
    pub class_code: u32,
    pub checksum_valid: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct PhoenixModuleInfo {
    pub tag: String,
    pub module_type: u8,
    pub offset: usize,
    pub compressed_size: u32,
    pub expanded_size: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct PhoenixSummary {
    pub container_signature: String,
    pub modules: Vec<PhoenixModuleInfo>,
    pub option_roms: Vec<PciOptionRom>,
}

pub fn scan_pci_option_roms(data: &[u8]) -> Vec<PciOptionRom> {
    let mut found = Vec::new();
    let mut off = 0usize;
    while off + 0x20 <= data.len() {
        if data[off] == 0x55 && data[off + 1] == 0xAA {
            let blocks = data[off + 2] as usize;
            let size_bytes = blocks * 512;
            if blocks > 0 && off + size_bytes <= data.len() {
                let pcir_ptr = u16::from_le_bytes([data[off + 0x18], data[off + 0x19]]) as usize;
                if (0x10..=0x80).contains(&pcir_ptr)
                    && off + pcir_ptr + 0x1A <= data.len()
                    && &data[off + pcir_ptr..off + pcir_ptr + 4] == b"PCIR"
                {
                    let pcir = off + pcir_ptr;
                    let vendor_id = u16::from_le_bytes([data[pcir + 4], data[pcir + 5]]);
                    let device_id = u16::from_le_bytes([data[pcir + 6], data[pcir + 7]]);
                    let class_code = ((data[pcir + 15] as u32) << 16)
                        | ((data[pcir + 14] as u32) << 8)
                        | (data[pcir + 13] as u32);
                    let checksum_valid = data[off..off + size_bytes]
                        .iter()
                        .fold(0u8, |a, &b| a.wrapping_add(b))
                        == 0;
                    found.push(PciOptionRom {
                        offset: off,
                        size_bytes,
                        vendor_id,
                        device_id,
                        class_code,
                        checksum_valid,
                    });
                }
            }
        }
        off += 512;
    }
    found
}

pub fn probe_phoenix_summary(data: &[u8]) -> Option<PhoenixSummary> {
    let sig = if data.windows(5).any(|w| w == b"BCPNV") {
        Some("BCPNV")
    } else if data.windows(4).any(|w| w == b"$BCH") {
        Some("$BCH")
    } else if data.windows(8).any(|w| w == b"Phoenix ") {
        Some("Phoenix")
    } else {
        None
    };

    let option_roms = scan_pci_option_roms(data);
    let container_signature = sig?;

    // Probe $BCH chained module headers if present (`<tag><type>` or 20-byte records with LZHUF sizes).
    let mut modules = Vec::new();
    if let Some(pos) = data.windows(4).position(|w| w == b"$BCH") {
        let mut cursor = pos + 0x20;
        let mut count = 0usize;
        while cursor + 24 <= data.len() && count < 64 {
            let tag = &data[cursor..cursor + 4];
            if tag.iter().all(|&b| b == 0xFF || b == 0x00) {
                break;
            }
            if tag.iter().all(|&b| (0x20..0x7F).contains(&b)) {
                let comp = u32::from_le_bytes([
                    data[cursor + 8],
                    data[cursor + 9],
                    data[cursor + 10],
                    data[cursor + 11],
                ]);
                let exp = u32::from_le_bytes([
                    data[cursor + 12],
                    data[cursor + 13],
                    data[cursor + 14],
                    data[cursor + 15],
                ]);
                if comp > 0 && comp <= data.len() as u32 {
                    modules.push(PhoenixModuleInfo {
                        tag: String::from_utf8_lossy(tag).into_owned(),
                        module_type: data[cursor + 4],
                        offset: cursor,
                        compressed_size: comp,
                        expanded_size: exp,
                    });
                }
            }
            cursor += 24;
            count += 1;
        }
    }

    Some(PhoenixSummary {
        container_signature: container_signature.to_string(),
        modules,
        option_roms,
    })
}

/// Decompress a Phoenix / Award LZHUF (`lh5`) stream up to `expected_size`.
pub fn lzhuf_decompress(input: &[u8], expected_size: usize) -> Result<Vec<u8>, String> {
    const CHAR_BIT: usize = 8;
    const THRESHOLD: usize = 3;
    const DICBIT: usize = 13;
    const DICSIZ: usize = 1 << DICBIT;
    const MAXMATCH: usize = 256;
    const NC: usize = 256 + MAXMATCH + 2 - THRESHOLD;
    const CBIT: usize = 9;
    const CODE_BIT: usize = 16;
    const NP: usize = DICBIT + 1;
    const NT: usize = CODE_BIT + 3;
    const PBIT: usize = 4;
    const TBIT: usize = 5;
    const NPT: usize = if NT > NP { NT } else { NP };

    if expected_size > 16 * 1024 * 1024 {
        return Err("LZHUF output exceeds 16 MiB cap".to_string());
    }

    struct BitReader<'a> {
        input: &'a [u8],
        pos: usize,
        bitbuf: u16,
        subbitbuf: u8,
        bitcount: usize,
    }

    impl<'a> BitReader<'a> {
        fn new(input: &'a [u8]) -> Self {
            let mut r = Self {
                input,
                pos: 0,
                bitbuf: 0,
                subbitbuf: 0,
                bitcount: 0,
            };
            r.fillbuf(2 * CHAR_BIT);
            r
        }

        fn fillbuf(&mut self, n: usize) {
            self.bitbuf <<= n;
            let mut rem = n;
            while rem > self.bitcount {
                rem -= self.bitcount;
                self.bitbuf |= (self.subbitbuf as u16) << rem;
                self.subbitbuf = if self.pos < self.input.len() {
                    let b = self.input[self.pos];
                    self.pos += 1;
                    b
                } else {
                    0
                };
                self.bitcount = CHAR_BIT;
            }
            self.bitcount -= rem;
            self.bitbuf |= (self.subbitbuf as u16) >> self.bitcount;
        }

        fn getbits(&mut self, n: usize) -> u16 {
            let x = self.bitbuf >> (2 * CHAR_BIT - n);
            self.fillbuf(n);
            x
        }
    }

    fn make_table(
        nchar: usize,
        bitlen: &[u8],
        tablebits: usize,
        table: &mut [i32],
        left: &mut [i32],
        right: &mut [i32],
    ) -> Result<(), String> {
        let mut avail = nchar as i32;
        let mut codeword = 0usize;
        let mut bit = 1usize << (tablebits - 1);
        let tblsize = 1usize << tablebits;
        let maxdepth = tablebits + 1;
        let mut depth = 1usize;
        let mut len = 1u8;
        let mut c: isize = -1;

        #[allow(clippy::too_many_arguments)]
        fn mktbl(
            n: usize,
            bitlen: &[u8],
            table: &mut [i32],
            left: &mut [i32],
            right: &mut [i32],
            avail: &mut i32,
            codeword: &mut usize,
            bit: &mut usize,
            tblsize: usize,
            maxdepth: usize,
            depth: &mut usize,
            len: &mut u8,
            c: &mut isize,
        ) -> Result<i32, String> {
            let mut i = 0i32;
            if *len as usize == *depth {
                while {
                    *c += 1;
                    (*c as usize) < n
                } {
                    if bitlen[*c as usize] == *len {
                        let start = *codeword;
                        *codeword += *bit;
                        if *codeword > tblsize {
                            return Err("LZHUF: bad table (codeword overflow)".to_string());
                        }
                        for entry in &mut table[start..*codeword] {
                            *entry = *c as i32;
                        }
                        return Ok(*c as i32);
                    }
                }
                *c = -1;
                *len += 1;
                *bit >>= 1;
            }
            *depth += 1;
            if *depth < maxdepth {
                let _ = mktbl(
                    n, bitlen, table, left, right, avail, codeword, bit, tblsize, maxdepth, depth,
                    len, c,
                )?;
                let _ = mktbl(
                    n, bitlen, table, left, right, avail, codeword, bit, tblsize, maxdepth, depth,
                    len, c,
                )?;
            } else if *depth > 16 {
                return Err("LZHUF: bad table (depth > 16)".to_string());
            } else {
                i = *avail;
                *avail += 1;
                if (i as usize) >= 2 * n - 1 {
                    return Err("LZHUF: bad table (avail overflow)".to_string());
                }
                left[i as usize] = mktbl(
                    n, bitlen, table, left, right, avail, codeword, bit, tblsize, maxdepth, depth,
                    len, c,
                )?;
                right[i as usize] = mktbl(
                    n, bitlen, table, left, right, avail, codeword, bit, tblsize, maxdepth, depth,
                    len, c,
                )?;
                if *codeword >= tblsize {
                    return Err("LZHUF: bad table (codeword >= tblsize)".to_string());
                }
                if *depth == maxdepth {
                    table[*codeword] = i;
                    *codeword += 1;
                }
            }
            *depth -= 1;
            Ok(i)
        }

        let _ = mktbl(
            nchar,
            bitlen,
            table,
            left,
            right,
            &mut avail,
            &mut codeword,
            &mut bit,
            tblsize,
            maxdepth,
            &mut depth,
            &mut len,
            &mut c,
        )?;
        let _ = mktbl(
            nchar,
            bitlen,
            table,
            left,
            right,
            &mut avail,
            &mut codeword,
            &mut bit,
            tblsize,
            maxdepth,
            &mut depth,
            &mut len,
            &mut c,
        )?;
        if codeword != tblsize {
            return Err("LZHUF: bad table (codeword != tblsize)".to_string());
        }
        Ok(())
    }

    let mut left = vec![0i32; 2 * NC - 1];
    let mut right = vec![0i32; 2 * NC - 1];
    let mut c_len = vec![0u8; NC];
    let mut pt_len = vec![0u8; NPT];
    let mut c_table = vec![0i32; 4096];
    let mut pt_table = vec![0i32; 256];
    let mut ring = vec![0x20u8; DICSIZ];

    let mut br = BitReader::new(input);
    let mut blocksize = 0usize;
    let mut r = 0usize;
    let mut out = Vec::with_capacity(expected_size);

    while out.len() < expected_size {
        if blocksize == 0 {
            blocksize = br.getbits(16) as usize;
            if blocksize == 0 {
                return Err("LZHUF: zero block size".to_string());
            }
            // readPtLen(NT, TBIT, 3)
            let n = br.getbits(TBIT) as usize;
            if n == 0 {
                let c = br.getbits(TBIT) as i32;
                pt_len[..NT].fill(0);
                pt_table.fill(c);
            } else {
                let mut i = 0usize;
                while i < n && i < NT {
                    let mut c = (br.bitbuf >> (16 - 3)) as u8;
                    if c == 7 {
                        let mut mask = 1u16 << (16 - 4);
                        while (br.bitbuf & mask) != 0 {
                            mask >>= 1;
                            c = c.saturating_add(1);
                        }
                    }
                    br.fillbuf(if c < 7 { 3 } else { (c - 3) as usize });
                    pt_len[i] = c;
                    i += 1;
                    if i == 3 {
                        let mut z = br.getbits(2);
                        while z > 0 && i < NT {
                            pt_len[i] = 0;
                            i += 1;
                            z -= 1;
                        }
                    }
                }
                while i < NT {
                    pt_len[i] = 0;
                    i += 1;
                }
                make_table(NT, &pt_len, 8, &mut pt_table, &mut left, &mut right)?;
            }

            // readCLen()
            let nc_in = br.getbits(CBIT) as usize;
            if nc_in == 0 {
                let c = br.getbits(CBIT) as i32;
                c_len.fill(0);
                c_table.fill(c);
            } else {
                let mut i = 0usize;
                while i < nc_in && i < NC {
                    let mut c = pt_table[(br.bitbuf >> 8) as usize];
                    if c as usize >= NT {
                        let mut mask = 1u16 << 7;
                        loop {
                            c = if (br.bitbuf & mask) != 0 {
                                right[c as usize]
                            } else {
                                left[c as usize]
                            };
                            mask >>= 1;
                            if (c as usize) < NT || mask == 0 {
                                break;
                            }
                        }
                    }
                    br.fillbuf(pt_len[c as usize] as usize);
                    if c <= 2 {
                        let mut run = if c == 0 {
                            1
                        } else if c == 1 {
                            br.getbits(4) as usize + 3
                        } else {
                            br.getbits(CBIT) as usize + 20
                        };
                        while run > 0 && i < NC {
                            c_len[i] = 0;
                            i += 1;
                            run -= 1;
                        }
                    } else {
                        c_len[i] = (c - 2) as u8;
                        i += 1;
                    }
                }
                while i < NC {
                    c_len[i] = 0;
                    i += 1;
                }
                make_table(NC, &c_len, 12, &mut c_table, &mut left, &mut right)?;
            }

            // readPtLen(NP, PBIT, -1)
            let np_in = br.getbits(PBIT) as usize;
            if np_in == 0 {
                let c = br.getbits(PBIT) as i32;
                pt_len[..NP].fill(0);
                pt_table.fill(c);
            } else {
                let mut i = 0usize;
                while i < np_in && i < NP {
                    let mut c = (br.bitbuf >> (16 - 3)) as u8;
                    if c == 7 {
                        let mut mask = 1u16 << (16 - 4);
                        while (br.bitbuf & mask) != 0 {
                            mask >>= 1;
                            c = c.saturating_add(1);
                        }
                    }
                    br.fillbuf(if c < 7 { 3 } else { (c - 3) as usize });
                    pt_len[i] = c;
                    i += 1;
                }
                while i < NP {
                    pt_len[i] = 0;
                    i += 1;
                }
                make_table(NP, &pt_len, 8, &mut pt_table, &mut left, &mut right)?;
            }
        }

        blocksize -= 1;
        let mut j = c_table[(br.bitbuf >> 4) as usize];
        if (j as usize) < NC {
            br.fillbuf(c_len[j as usize] as usize);
        } else {
            br.fillbuf(12);
            let mut mask = 1u16 << 15;
            loop {
                j = if (br.bitbuf & mask) != 0 {
                    right[j as usize]
                } else {
                    left[j as usize]
                };
                mask >>= 1;
                if (j as usize) < NC || mask == 0 {
                    break;
                }
            }
            br.fillbuf(c_len[j as usize].saturating_sub(12) as usize);
        }

        let sym = j as usize;
        if sym < 256 {
            let ch = sym as u8;
            out.push(ch);
            ring[r] = ch;
            r = (r + 1) & (DICSIZ - 1);
        } else {
            let match_len = sym - 256 + THRESHOLD;
            let mut p = pt_table[(br.bitbuf >> 8) as usize];
            if (p as usize) < NP {
                br.fillbuf(pt_len[p as usize] as usize);
            } else {
                br.fillbuf(8);
                let mut mask = 1u16 << 15;
                loop {
                    p = if (br.bitbuf & mask) != 0 {
                        right[p as usize]
                    } else {
                        left[p as usize]
                    };
                    mask >>= 1;
                    if (p as usize) < NP || mask == 0 {
                        break;
                    }
                }
                br.fillbuf(pt_len[p as usize].saturating_sub(8) as usize);
            }
            let pos_bits = if p > 0 {
                let b = (p - 1) as usize;
                let extra = br.getbits(b) as usize;
                (1usize << b) + extra
            } else {
                0
            };
            let mut src = r.wrapping_sub(pos_bits + 1) & (DICSIZ - 1);
            for _ in 0..match_len {
                if out.len() >= expected_size {
                    break;
                }
                let ch = ring[src];
                out.push(ch);
                ring[r] = ch;
                r = (r + 1) & (DICSIZ - 1);
                src = (src + 1) & (DICSIZ - 1);
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_pci_option_rom_and_checksum() {
        let mut buf = vec![0u8; 1024];
        buf[512] = 0x55;
        buf[513] = 0xAA;
        buf[514] = 1; // 512 bytes
        buf[512 + 0x18..512 + 0x1A].copy_from_slice(&0x20u16.to_le_bytes());
        buf[512 + 0x20..512 + 0x24].copy_from_slice(b"PCIR");
        buf[512 + 0x24..512 + 0x26].copy_from_slice(&0x1002u16.to_le_bytes());
        buf[512 + 0x26..512 + 0x28].copy_from_slice(&0x731Fu16.to_le_bytes());
        buf[512 + 0x2D] = 0x00;
        buf[512 + 0x2E] = 0x00;
        buf[512 + 0x2F] = 0x03;
        let sum = buf[512..1024]
            .iter()
            .fold(0u8, |a, &b| a.wrapping_add(b));
        buf[1023] = 0u8.wrapping_sub(sum);

        let roms = scan_pci_option_roms(&buf);
        assert_eq!(roms.len(), 1);
        assert_eq!(roms[0].vendor_id, 0x1002);
        assert_eq!(roms[0].device_id, 0x731F);
        assert_eq!(roms[0].class_code, 0x030000);
        assert!(roms[0].checksum_valid);
    }
}
