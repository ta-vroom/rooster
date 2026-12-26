use std::io::{self, Read, Write};

const NEWC_MAGIC: &[u8; 6] = b"070701";
const HEADER_LEN: usize = 110;
const MAX_NAME_SIZE: usize = 4096; // Linux PATH_MAX, including the NUL.
const TRAILER_NAME: &str = "TRAILER!!!";

pub const S_IFMT: u32 = 0o170000;
pub const S_IFDIR: u32 = 0o040000;
pub const S_IFREG: u32 = 0o100000;
pub const S_IFLNK: u32 = 0o120000;

fn normalize_cpio_path(path: &str) -> io::Result<&str> {
    let trimmed = path.trim_start_matches('/').trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "cpio entry path cannot be empty or root '/'",
        ));
    }
    Ok(trimmed)
}

fn pad4_len(len: usize) -> usize {
    (4 - (len % 4)) % 4
}

fn write_hex8(dst: &mut [u8], mut val: u32) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for slot in dst.iter_mut().rev() {
        *slot = HEX[(val & 0xf) as usize];
        val >>= 4;
    }
}

fn write_padding<W: Write>(w: &mut W, len: usize) -> io::Result<()> {
    let pad = pad4_len(len);
    if pad > 0 {
        w.write_all(&[0u8; 4][..pad])?;
    }
    Ok(())
}

/// Pure-Rust writer for SVR4 portable `newc` (`070701`) CPIO archives.
pub struct CpioWriter<W: Write> {
    inner: W,
    next_ino: u32,
    bytes_written: usize,
    header: Vec<u8>,
}

impl<W: Write> CpioWriter<W> {
    pub fn new(inner: W) -> Self {
        Self {
            inner,
            next_ino: 1,
            bytes_written: 0,
            header: Vec::new(),
        }
    }

    pub fn bytes_written(&self) -> usize {
        self.bytes_written
    }

    /// Number of archive members, including automatically added directories.
    pub fn entry_count(&self) -> usize {
        self.next_ino.wrapping_sub(1) as usize
    }

    pub fn add_dir(&mut self, path: &str, mode: u32) -> io::Result<()> {
        let perm = mode & 0o7777;
        self.write_entry(path, S_IFDIR | perm, 2, &[])
    }

    pub fn add_file(&mut self, path: &str, mode: u32, data: &[u8]) -> io::Result<()> {
        let perm = mode & 0o7777;
        self.write_entry(path, S_IFREG | perm, 1, data)
    }

    /// Copy exactly `size` bytes without buffering the complete file.
    pub fn add_file_from_reader(
        &mut self,
        path: &str,
        mode: u32,
        size: u64,
        reader: impl Read,
    ) -> io::Result<()> {
        self.write_header(path, S_IFREG | (mode & 0o7777), 1, size)?;
        if io::copy(&mut reader.take(size), &mut self.inner)? != size {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        }
        self.finish_payload(size as usize)
    }

    pub fn add_symlink(&mut self, path: &str, target: &str) -> io::Result<()> {
        self.write_entry(path, S_IFLNK | 0o777, 1, target.as_bytes())
    }

    pub fn finish(mut self) -> io::Result<(W, usize)> {
        self.next_ino = 0;
        self.write_header(TRAILER_NAME, 0, 1, 0)?;
        // Pad archive to 512-byte block boundary for maximum kernel compatibility.
        let rem = self.bytes_written % 512;
        if rem != 0 {
            let pad = 512 - rem;
            let zeros = [0u8; 512];
            self.inner.write_all(&zeros[..pad])?;
            self.bytes_written += pad;
        }
        self.inner.flush()?;
        Ok((self.inner, self.bytes_written))
    }

    fn write_entry(&mut self, path: &str, mode: u32, nlink: u32, data: &[u8]) -> io::Result<()> {
        self.write_header(path, mode, nlink, data.len() as u64)?;
        self.inner.write_all(data)?;
        self.finish_payload(data.len())
    }

    fn write_header(&mut self, path: &str, mode: u32, nlink: u32, size: u64) -> io::Result<()> {
        let name = normalize_cpio_path(path)?;
        let filesize = u32::try_from(size).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{name} exceeds the newc file size limit"),
            )
        })?;
        let namesize = name.len() + 1;
        if namesize > MAX_NAME_SIZE || name.contains('\0') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid initramfs path",
            ));
        }
        let ino = self.next_ino;
        self.next_ino = self.next_ino.wrapping_add(1);
        let header = &mut self.header;
        header.clear();
        header.resize(HEADER_LEN, b'0');
        header[..6].copy_from_slice(NEWC_MAGIC);
        write_hex8(&mut header[6..14], ino);
        write_hex8(&mut header[14..22], mode);
        write_hex8(&mut header[38..46], nlink);
        write_hex8(&mut header[54..62], filesize);
        write_hex8(&mut header[94..102], namesize as u32);

        header.extend_from_slice(name.as_bytes());
        header.resize((HEADER_LEN + namesize).next_multiple_of(4), 0);
        self.inner.write_all(header)?;
        self.bytes_written += header.len();
        Ok(())
    }

    fn finish_payload(&mut self, size: usize) -> io::Result<()> {
        write_padding(&mut self.inner, size)?;
        self.bytes_written += size + pad4_len(size);
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CpioEntry {
    pub name: String,
    pub mode: u32,
    pub data: Vec<u8>,
}

impl CpioEntry {
    pub fn is_dir(&self) -> bool {
        (self.mode & S_IFMT) == S_IFDIR
    }

    pub fn is_file(&self) -> bool {
        (self.mode & S_IFMT) == S_IFREG
    }

    pub fn is_symlink(&self) -> bool {
        (self.mode & S_IFMT) == S_IFLNK
    }
}

fn parse_hex_u32(slice: &[u8]) -> io::Result<u32> {
    let s = std::str::from_utf8(slice)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF8 cpio header field"))?;
    u32::from_str_radix(s, 16).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid hex in cpio header '{s}': {e}"),
        )
    })
}

fn discard_padding<R: Read>(r: &mut R, len: usize) -> io::Result<()> {
    let pad = pad4_len(len);
    if pad > 0 {
        let mut buf = [0u8; 4];
        r.read_exact(&mut buf[..pad])?;
    }
    Ok(())
}

struct CountingReader<R> {
    inner: R,
    bytes_read: usize,
}

impl<R: Read> Read for CountingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.bytes_read += n;
        Ok(n)
    }
}

/// Streams an SVR4 portable `newc` (`070701`) CPIO stream until `TRAILER!!!` or early stop.
///
/// For each non-trailer entry, invokes `on_entry(name, mode, filesize, payload_reader)`.
/// Unread payload bytes are drained automatically before advancing to the next entry.
/// Returning `Ok(false)` stops iteration immediately. Returns the number of CPIO bytes consumed.
pub fn visit_cpio_entries<R, F>(reader: R, mut on_entry: F) -> io::Result<usize>
where
    R: Read,
    F: FnMut(&str, u32, usize, &mut dyn Read) -> io::Result<bool>,
{
    let mut reader = CountingReader {
        inner: reader,
        bytes_read: 0,
    };
    let mut header = [0u8; HEADER_LEN];
    let mut entry_seen = false;
    let mut name_buf = Vec::new();

    loop {
        // Trailerless newc streams may end between entries, never mid-header.
        match reader.read(&mut header) {
            Ok(0) if entry_seen => break,
            Ok(n) => reader.read_exact(&mut header[n..])?,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }

        if &header[0..6] != NEWC_MAGIC {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected cpio magic: {:?}", &header[0..6]),
            ));
        }

        let mode = parse_hex_u32(&header[14..22])?;
        let filesize = parse_hex_u32(&header[54..62])? as usize;
        let namesize = parse_hex_u32(&header[94..102])? as usize;

        if !(1..=MAX_NAME_SIZE).contains(&namesize) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid initramfs name size",
            ));
        }

        name_buf.resize(namesize, 0);
        reader.read_exact(&mut name_buf)?;
        discard_padding(&mut reader, HEADER_LEN + namesize)?;

        // Linux also accepts extra terminal NULs for alignment.
        if name_buf.pop() != Some(0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "missing cpio name terminator",
            ));
        }
        while name_buf.last() == Some(&0) {
            name_buf.pop();
        }
        if name_buf.is_empty() || name_buf.contains(&0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid cpio name terminator",
            ));
        }
        let name = std::str::from_utf8(&name_buf)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF8 cpio entry name"))?;

        if name == TRAILER_NAME {
            if filesize > 0 {
                let mut limited = (&mut reader).take(filesize as u64);
                io::copy(&mut limited, &mut io::sink())?;
                if limited.limit() > 0 {
                    return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
                }
                discard_padding(&mut reader, filesize)?;
            }
            break;
        }

        entry_seen = true;
        let mut limited = (&mut reader).take(filesize as u64);
        let keep_going = on_entry(name, mode, filesize, &mut limited)?;
        if !keep_going {
            break;
        }
        if limited.limit() > 0 {
            io::copy(&mut limited, &mut io::sink())?;
            if limited.limit() > 0 {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
            }
        }
        if filesize > 0 {
            discard_padding(&mut reader, filesize)?;
        }
    }

    Ok(reader.bytes_read)
}

/// Reads all entries from an SVR4 portable `newc` (`070701`) CPIO stream until `TRAILER!!!`.
pub fn read_cpio_entries<R: Read>(reader: R) -> io::Result<Vec<CpioEntry>> {
    let mut entries = Vec::new();
    visit_cpio_entries(reader, |name, mode, filesize, payload| {
        let mut data = Vec::with_capacity(filesize.min(64 * 1024));
        if filesize > 0 {
            payload.read_to_end(&mut data)?;
        }
        entries.push(CpioEntry {
            name: name.to_string(),
            mode,
            data,
        });
        Ok(true)
    })?;
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn streamed_payload_and_newc_limits() {
        let mut writer = CpioWriter::new(Vec::new());
        let err = writer
            .add_file_from_reader("huge", 0, u64::from(u32::MAX) + 1, io::empty())
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(writer.bytes_written(), 0);
        writer
            .add_file_from_reader("file", 0o600, 3, &b"abc"[..])
            .unwrap();
        let (raw, _) = writer.finish().unwrap();
        assert_eq!(read_cpio_entries(&raw[..]).unwrap()[0].data, b"abc");
        let mut writer = CpioWriter::new(io::sink());
        assert_eq!(
            writer
                .add_file_from_reader("short", 0, 4, &b"abc"[..])
                .unwrap_err()
                .kind(),
            io::ErrorKind::UnexpectedEof
        );
    }

    #[test]
    fn only_accept_eof_between_complete_entries() {
        let mut writer = CpioWriter::new(Vec::new());
        writer.add_dir("a", 0o755).unwrap();
        let boundary = writer.bytes_written();
        writer.add_file("b", 0o600, b"12345").unwrap();
        let end = writer.bytes_written();
        let (raw, _) = writer.finish().unwrap();
        assert_eq!(read_cpio_entries(&raw[..boundary]).unwrap().len(), 1);
        for cut in boundary + 1..end {
            assert_eq!(
                read_cpio_entries(&raw[..cut]).unwrap_err().kind(),
                io::ErrorKind::UnexpectedEof,
                "cut {cut}"
            );
        }
    }

    #[test]
    fn cpio_newc_roundtrip_all_alignments() {
        let mut buf = Vec::new();
        let mut writer = CpioWriter::new(&mut buf);
        writer.add_dir("/dev", 0o755).unwrap();
        writer.add_dir("usr/lib", 0o755).unwrap();
        // Test file sizes 0, 1, 2, 3, 4, 5 to exercise every 4-byte alignment boundary.
        writer.add_file("f0", 0o644, b"").unwrap();
        writer.add_file("f1", 0o644, b"a").unwrap();
        writer.add_file("f12", 0o644, b"ab").unwrap();
        writer.add_file("f123", 0o644, b"abc").unwrap();
        writer.add_file("f1234", 0o644, b"abcd").unwrap();
        writer.add_file("/init", 0o755, b"hello init!").unwrap();
        writer.add_symlink("bin/sh", "/bin/busybox").unwrap();
        let (_, total) = writer.finish().unwrap();
        assert_eq!(total % 512, 0);

        let entries = read_cpio_entries(buf.as_slice()).unwrap();
        assert_eq!(entries.len(), 9);
        assert_eq!(entries[0].name, "dev");
        assert!(entries[0].is_dir());
        assert_eq!(entries[2].data, b"");
        assert_eq!(entries[3].data, b"a");
        assert_eq!(entries[4].data, b"ab");
        assert_eq!(entries[5].data, b"abc");
        assert_eq!(entries[6].data, b"abcd");
        assert_eq!(entries[7].name, "init");
        assert!(entries[7].is_file());
        assert_eq!(entries[7].mode & 0o777, 0o755);
        assert_eq!(entries[7].data, b"hello init!");
        assert_eq!(entries[8].name, "bin/sh");
        assert!(entries[8].is_symlink());
        assert_eq!(entries[8].data, b"/bin/busybox");
    }

    #[test]
    fn rejects_empty_path() {
        let mut buf = Vec::new();
        let mut writer = CpioWriter::new(&mut buf);
        assert!(writer.add_dir("/", 0o755).is_err());
        assert!(writer.add_file("", 0o644, b"").is_err());
    }

    #[test]
    fn visit_cpio_entries_skips_unwanted_payloads_and_stops_early() {
        let mut buf = Vec::new();
        let mut writer = CpioWriter::new(&mut buf);
        writer.add_file("first", 0o644, b"skip_me_12345").unwrap();
        writer.add_file("second", 0o644, b"read_me!").unwrap();
        writer.add_file("third", 0o644, b"never_visited").unwrap();
        writer.finish().unwrap();

        let mut visited = Vec::new();
        let mut found = Vec::new();
        visit_cpio_entries(buf.as_slice(), |name, _mode, _size, payload| {
            visited.push(name.to_string());
            if name == "second" {
                payload.read_to_end(&mut found)?;
                return Ok(false);
            }
            Ok(true)
        })
        .unwrap();

        assert_eq!(visited, vec!["first", "second"]);
        assert_eq!(found, b"read_me!");
    }
}
