//! Small writers of synthetic archives for tests and fuzz seeds: USTAR,
//! stored ZIP and RAR5, gzip and zlib with stored Deflate blocks, and the
//! CRC-32 that they and the 7z seeds need. They use only the standard library, so the fuzz
//! package, which has no dev-dependencies, includes them too. The
//! `rustleaks-sources` archive tests and fuzz support, the CLI tests and the
//! core fuzz profile include this file with `#[path]`.

/// The CRC-32 of ZIP, RAR, gzip and 7z (reflected polynomial `0xedb88320`).
pub fn crc32(bytes: &[u8]) -> u32 {
    const fn table() -> [u32; 256] {
        let mut table = [0_u32; 256];
        let mut index = 0;
        while index < 256 {
            #[allow(
                clippy::cast_possible_truncation,
                reason = "table indices are below 256"
            )]
            let mut crc = index as u32;
            let mut bit = 0;
            while bit < 8 {
                crc = if crc & 1 == 1 {
                    (crc >> 1) ^ 0xedb8_8320
                } else {
                    crc >> 1
                };
                bit += 1;
            }
            table[index] = crc;
            index += 1;
        }
        table
    }
    static TABLE: [u32; 256] = table();
    !bytes.iter().fold(!0_u32, |crc, byte| {
        (crc >> 8) ^ TABLE[((crc ^ u32::from(*byte)) & 0xff) as usize]
    })
}

/// A USTAR archive of regular files with mode 0644, followed by the two empty
/// end blocks.
pub fn synthetic_tar(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut output = Vec::new();
    for &(name, body) in entries {
        assert!(name.len() <= 100);
        let mut header = [0_u8; 512];
        header[..name.len()].copy_from_slice(name.as_bytes());
        header[100..108].copy_from_slice(b"0000644\0");
        header[108..116].copy_from_slice(b"0000000\0");
        header[116..124].copy_from_slice(b"0000000\0");
        header[124..136].copy_from_slice(format!("{:011o}\0", body.len()).as_bytes());
        header[136..148].copy_from_slice(b"00000000000\0");
        header[148..156].fill(b' ');
        header[156] = b'0';
        header[257..263].copy_from_slice(b"ustar\0");
        header[263..265].copy_from_slice(b"00");
        let checksum: usize = header.iter().map(|&byte| usize::from(byte)).sum();
        header[148..156].copy_from_slice(format!("{checksum:06o}\0 ").as_bytes());
        output.extend_from_slice(&header);
        output.extend_from_slice(body);
        output.resize(output.len().div_ceil(512) * 512, 0);
    }
    output.resize(output.len() + 1024, 0);
    output
}

/// A RAR5 archive of stored members, each with a CRC-32.
pub fn stored_rar(entries: &[(&str, &[u8])]) -> Vec<u8> {
    fn put_vint(output: &mut Vec<u8>, mut value: u64) {
        loop {
            let byte = u8::try_from(value & 0x7f).expect("seven bits");
            value >>= 7;
            output.push(if value == 0 { byte } else { byte | 0x80 });
            if value == 0 {
                return;
            }
        }
    }

    fn block(output: &mut Vec<u8>, kind: u64, flags: u64, data: &[u8], payload: &[u8]) {
        let mut header = Vec::new();
        put_vint(&mut header, kind);
        put_vint(&mut header, flags);
        if flags & 2 != 0 {
            put_vint(&mut header, payload.len() as u64);
        }
        header.extend_from_slice(data);
        let mut checked = Vec::new();
        put_vint(&mut checked, header.len() as u64);
        checked.extend_from_slice(&header);
        output.extend_from_slice(&crc32(&checked).to_le_bytes());
        output.extend_from_slice(&checked);
        output.extend_from_slice(payload);
    }

    let mut output = b"Rar!\x1a\x07\x01\x00".to_vec();
    block(&mut output, 1, 0, &[0], &[]);
    for &(name, body) in entries {
        let mut file = Vec::new();
        put_vint(&mut file, 0x0004); // CRC32 present.
        put_vint(&mut file, body.len() as u64);
        put_vint(&mut file, 0);
        file.extend_from_slice(&crc32(body).to_le_bytes());
        put_vint(&mut file, 0); // Stored.
        put_vint(&mut file, 1);
        put_vint(&mut file, name.len() as u64);
        file.extend_from_slice(name.as_bytes());
        block(&mut output, 2, 2, &file, body);
    }
    block(&mut output, 5, 0, &[0], &[]);
    output
}

/// A gzip member with stored Deflate blocks.
pub fn gzip_stored(payload: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 255];
    bytes.extend_from_slice(&stored_deflate(payload));
    bytes.extend_from_slice(&crc32(payload).to_le_bytes());
    bytes.extend_from_slice(
        &u32::try_from(payload.len())
            .expect("small payload")
            .to_le_bytes(),
    );
    bytes
}

/// A zlib stream with stored Deflate blocks.
pub fn zlib_stored(payload: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0x78, 0x01];
    bytes.extend_from_slice(&stored_deflate(payload));
    let (mut a, mut b) = (1_u32, 0_u32);
    for byte in payload {
        a = (a + u32::from(*byte)) % 65_521;
        b = (b + a) % 65_521;
    }
    bytes.extend_from_slice(&((b << 16) | a).to_be_bytes());
    bytes
}

fn stored_deflate(payload: &[u8]) -> Vec<u8> {
    if payload.is_empty() {
        return vec![1, 0, 0, 255, 255];
    }
    let mut bytes = Vec::new();
    for (index, chunk) in payload.chunks(usize::from(u16::MAX)).enumerate() {
        bytes.push(u8::from(
            index + 1 == payload.len().div_ceil(usize::from(u16::MAX)),
        ));
        let len = u16::try_from(chunk.len()).expect("bounded stored block");
        bytes.extend_from_slice(&len.to_le_bytes());
        bytes.extend_from_slice(&(!len).to_le_bytes());
        bytes.extend_from_slice(chunk);
    }
    bytes
}

/// A stored ZIP archive: a local header, name and body for each entry, then
/// the central directory and the end of central directory record. Both
/// headers of an entry give the same CRC; `true` in the third field flips
/// its lowest bit, so that the body no longer matches it.
pub fn stored_zip(entries: &[(&[u8], &[u8], bool)]) -> Vec<u8> {
    prefixed_zip(entries, b"", false, false)
}

/// A stored ZIP with bytes before its first local header. ZIP64 writes a
/// ZIP64 end record and locator followed by sentinel fields in the classic
/// end record. Absolute offsets include the prefix; relative offsets start
/// at the first local header, as when text is prepended to an existing ZIP.
pub fn prefixed_zip(
    entries: &[(&[u8], &[u8], bool)],
    prefix: &[u8],
    zip64: bool,
    absolute_offsets: bool,
) -> Vec<u8> {
    let mut data = prefix.to_vec();
    let mut central = Vec::new();
    let offset_base = if absolute_offsets { 0 } else { prefix.len() };
    for &(name, body, corrupt_crc) in entries {
        let crc = (crc32(body) ^ u32::from(corrupt_crc)).to_le_bytes();
        let size = u32::try_from(body.len()).unwrap().to_le_bytes();
        let name_size = u16::try_from(name.len()).unwrap().to_le_bytes();
        let offset = u32::try_from(data.len() - offset_base)
            .unwrap()
            .to_le_bytes();
        let mut local = [0_u8; 30];
        local[..4].copy_from_slice(b"PK\x03\x04");
        local[4..6].copy_from_slice(&20_u16.to_le_bytes());
        local[14..18].copy_from_slice(&crc);
        local[18..22].copy_from_slice(&size);
        local[22..26].copy_from_slice(&size);
        local[26..28].copy_from_slice(&name_size);
        data.extend_from_slice(&local);
        data.extend_from_slice(name);
        data.extend_from_slice(body);
        let mut entry = [0_u8; 46];
        entry[..4].copy_from_slice(b"PK\x01\x02");
        entry[4..6].copy_from_slice(&20_u16.to_le_bytes());
        entry[6..8].copy_from_slice(&20_u16.to_le_bytes());
        entry[16..20].copy_from_slice(&crc);
        entry[20..24].copy_from_slice(&size);
        entry[24..28].copy_from_slice(&size);
        entry[28..30].copy_from_slice(&name_size);
        entry[42..46].copy_from_slice(&offset);
        central.extend_from_slice(&entry);
        central.extend_from_slice(name);
    }
    let directory_offset = data.len() - offset_base;
    data.extend_from_slice(&central);
    if zip64 {
        let end_offset = data.len() - offset_base;
        let mut end = [0_u8; 56];
        end[..4].copy_from_slice(b"PK\x06\x06");
        end[4..12].copy_from_slice(&44_u64.to_le_bytes());
        end[12..14].copy_from_slice(&45_u16.to_le_bytes());
        end[14..16].copy_from_slice(&45_u16.to_le_bytes());
        let count = u64::try_from(entries.len()).unwrap().to_le_bytes();
        end[24..32].copy_from_slice(&count);
        end[32..40].copy_from_slice(&count);
        end[40..48].copy_from_slice(&u64::try_from(central.len()).unwrap().to_le_bytes());
        end[48..56].copy_from_slice(&u64::try_from(directory_offset).unwrap().to_le_bytes());
        data.extend_from_slice(&end);
        let mut locator = [0_u8; 20];
        locator[..4].copy_from_slice(b"PK\x06\x07");
        locator[8..16].copy_from_slice(&u64::try_from(end_offset).unwrap().to_le_bytes());
        locator[16..20].copy_from_slice(&1_u32.to_le_bytes());
        data.extend_from_slice(&locator);
    }
    let mut end = [0_u8; 22];
    end[..4].copy_from_slice(b"PK\x05\x06");
    if zip64 {
        end[8..20].fill(0xff);
    } else {
        let count = u16::try_from(entries.len()).unwrap().to_le_bytes();
        end[8..10].copy_from_slice(&count);
        end[10..12].copy_from_slice(&count);
        end[12..16].copy_from_slice(&u32::try_from(central.len()).unwrap().to_le_bytes());
        end[16..20].copy_from_slice(&u32::try_from(directory_offset).unwrap().to_le_bytes());
    }
    data.extend_from_slice(&end);
    data
}
