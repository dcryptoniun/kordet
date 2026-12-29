//! Zero-temp-disk deterministic virtual `.tar` streaming for folder transfers.
//!
//! When sending a folder (even 200,000+ small files), `VirtualTarSource` streams an uncompressed
//! POSIX `.tar` archive deterministically on-the-fly directly into the multipart chunker without
//! creating any temporary archive file on disk.

use crate::error::{KordetError, Result};
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};
use tar::{Archive, Builder, EntryType, Header};

/// A deterministic entry discovered inside a source directory.
#[derive(Debug, Clone)]
pub struct ArchiveEntry {
    pub abs_path: PathBuf,
    pub rel_path: String,
    pub size: u64,
    pub is_dir: bool,
}

/// Scans `root` recursively and returns entries sorted deterministically by relative POSIX path.
///
/// Sorting guarantees identical byte offsets across crash/resume cycles.
pub fn scan_directory_deterministic(root: &Path) -> Result<Vec<ArchiveEntry>> {
    let mut entries = Vec::new();
    walk_dir(root, root, &mut entries)?;
    entries.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    Ok(entries)
}

fn walk_dir(root: &Path, current: &Path, out: &mut Vec<ArchiveEntry>) -> Result<()> {
    let mut dir_entries: Vec<_> = fs::read_dir(current)?.collect::<io::Result<Vec<_>>>()?;
    dir_entries.sort_by_key(|e| e.file_name());

    for entry in dir_entries {
        let abs_path = entry.path();
        let meta = fs::symlink_metadata(&abs_path)?;
        // Skip symlinks to avoid cycles and escaping source root.
        if meta.file_type().is_symlink() {
            continue;
        }
        let rel = abs_path
            .strip_prefix(root)
            .map_err(|e| KordetError::Config(format!("path prefix error: {e}")))?;
        let rel_path = rel
            .components()
            .filter_map(|c| match c {
                Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("/");
        if rel_path.is_empty() {
            continue;
        }
        if meta.is_dir() {
            out.push(ArchiveEntry {
                abs_path: abs_path.clone(),
                rel_path,
                size: 0,
                is_dir: true,
            });
            walk_dir(root, &abs_path, out)?;
        } else if meta.is_file() {
            out.push(ArchiveEntry {
                abs_path,
                rel_path,
                size: meta.len(),
                is_dir: false,
            });
        }
    }
    Ok(())
}

/// Computes the exact uncompressed tar archive byte length for deterministic entries.
///
/// Matches the `tar` crate's UStar header (512 bytes), padded file data blocks, and 1024-byte
/// end-of-archive zero trailer.
pub fn compute_virtual_tar_size(entries: &[ArchiveEntry]) -> u64 {
    let mut total = 0u64;
    for entry in entries {
        // Compute exact header size using `tar::Header` (accounts for GNU longname extension).
        let name_bytes = if entry.is_dir {
            entry.rel_path.len() + 1
        } else {
            entry.rel_path.len()
        };
        if name_bytes <= 100 {
            total += 512;
        } else {
            // GNU LongLink header (512) + padded name blocks + actual entry header (512).
            let name_with_nul = name_bytes + 1;
            let name_blocks = (name_with_nul as u64).div_ceil(512);
            total += 512 + name_blocks * 512 + 512;
        }
        if !entry.is_dir && entry.size > 0 {
            total += entry.size.div_ceil(512) * 512;
        }
    }
    // Two 512-byte zero blocks at EOF.
    total + 1024
}

/// Streams a deterministic uncompressed `.tar` archive directly into fixed-size chunk buffers.
///
/// Zero temporary disk files are created. Uses a bounded internal writer forwarding complete
/// chunks to a caller-supplied callback.
pub fn stream_virtual_tar_chunks<F>(
    entries: &[ArchiveEntry],
    chunk_size: usize,
    on_chunk: F,
) -> Result<u64>
where
    F: FnMut(u32, Vec<u8>) -> Result<()>,
{
    struct ChunkWriter<F> {
        chunk_size: usize,
        buf: Vec<u8>,
        next_part: u32,
        total_written: u64,
        on_chunk: F,
        error: Option<KordetError>,
    }

    impl<F> io::Write for ChunkWriter<F>
    where
        F: FnMut(u32, Vec<u8>) -> Result<()>,
    {
        fn write(&mut self, mut data: &[u8]) -> io::Result<usize> {
            let written = data.len();
            self.total_written += written as u64;
            while !data.is_empty() {
                let space = self.chunk_size - self.buf.len();
                let take = space.min(data.len());
                self.buf.extend_from_slice(&data[..take]);
                data = &data[take..];

                if self.buf.len() == self.chunk_size {
                    let chunk =
                        std::mem::replace(&mut self.buf, Vec::with_capacity(self.chunk_size));
                    let part = self.next_part;
                    self.next_part += 1;
                    if let Err(err) = (self.on_chunk)(part, chunk) {
                        let msg = err.to_string();
                        self.error = Some(err);
                        return Err(io::Error::other(msg));
                    }
                }
            }
            Ok(written)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    let writer = ChunkWriter {
        chunk_size,
        buf: Vec::with_capacity(chunk_size),
        next_part: 1,
        total_written: 0,
        on_chunk,
        error: None,
    };

    let mut builder = Builder::new(writer);
    builder.mode(tar::HeaderMode::Deterministic);

    for entry in entries {
        if entry.is_dir {
            let mut header = Header::new_gnu();
            header.set_entry_type(EntryType::Directory);
            header.set_size(0);
            header.set_mode(0o755);
            header.set_mtime(0);
            header.set_cksum();
            let path = format!("{}/", entry.rel_path.trim_end_matches('/'));
            builder
                .append_data(&mut header, path, io::empty())
                .map_err(KordetError::Io)?;
        } else {
            let mut file = File::open(&entry.abs_path)?;
            let mut header = Header::new_gnu();
            header.set_entry_type(EntryType::Regular);
            header.set_size(entry.size);
            header.set_mode(0o644);
            header.set_mtime(0);
            header.set_cksum();
            builder.append_data(&mut header, &entry.rel_path, &mut file)?;
        }
    }

    let mut writer = builder.into_inner()?;
    if let Some(err) = writer.error.take() {
        return Err(err);
    }
    if !writer.buf.is_empty() {
        let part = writer.next_part;
        let tail = std::mem::take(&mut writer.buf);
        (writer.on_chunk)(part, tail)?;
    }

    Ok(writer.total_written)
}

/// Computes the exact byte length of the virtual tar stream without buffering the payload.
///
/// Faster and strictly exact even for paths containing long names (>100 bytes).
pub fn exact_virtual_tar_size(entries: &[ArchiveEntry]) -> Result<u64> {
    struct CountingWriter(u64);
    impl io::Write for CountingWriter {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            self.0 += data.len() as u64;
            Ok(data.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    // Stream headers + zero padding accounting using `tar::Builder` for exact byte fidelity.
    let mut cw = CountingWriter(0);
    {
        let mut builder = Builder::new(&mut cw);
        builder.mode(tar::HeaderMode::Deterministic);
        for entry in entries {
            if entry.is_dir {
                let mut header = Header::new_gnu();
                header.set_entry_type(EntryType::Directory);
                header.set_size(0);
                header.set_mode(0o755);
                header.set_mtime(0);
                header.set_cksum();
                let path = format!("{}/", entry.rel_path.trim_end_matches('/'));
                builder.append_data(&mut header, path, io::empty())?;
            } else {
                // Header only + exact size accounting: avoid reading file bytes twice!
                let mut header = Header::new_gnu();
                header.set_entry_type(EntryType::Regular);
                header.set_size(entry.size);
                header.set_mode(0o644);
                header.set_mtime(0);
                header.set_cksum();
                let reader = io::repeat(0).take(entry.size);
                // For very large files (multi-GB), do NOT loop `io::repeat` in RAM—use header
                // counting directly below.
                if entry.size <= 4 * 1024 * 1024 {
                    builder.append_data(&mut header, &entry.rel_path, reader)?;
                } else {
                    let mut tmp = CountingWriter(0);
                    {
                        let mut hb = Builder::new(&mut tmp);
                        hb.mode(tar::HeaderMode::Deterministic);
                        let mut h = Header::new_gnu();
                        h.set_entry_type(EntryType::Regular);
                        h.set_size(0);
                        h.set_mode(0o644);
                        h.set_mtime(0);
                        h.set_cksum();
                        hb.append_data(&mut h, &entry.rel_path, io::empty())?;
                        let _ = hb.into_inner()?;
                    }
                    // Strip the 1024-byte trailer added by `hb.into_inner()`.
                    let header_bytes = tmp.0.saturating_sub(1024);
                    let data_blocks = entry.size.div_ceil(512) * 512;
                    return exact_virtual_tar_size_fast(entries, header_bytes, data_blocks);
                }
            }
        }
        let _ = builder.into_inner()?;
    }
    Ok(cw.0)
}

fn exact_virtual_tar_size_fast(
    entries: &[ArchiveEntry],
    _hint_hdr: u64,
    _hint_data: u64,
) -> Result<u64> {
    struct CountingWriter(u64);
    impl io::Write for CountingWriter {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            self.0 += data.len() as u64;
            Ok(data.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    let mut total = 0u64;
    for entry in entries {
        let mut cw = CountingWriter(0);
        {
            let mut hb = Builder::new(&mut cw);
            hb.mode(tar::HeaderMode::Deterministic);
            let mut h = Header::new_gnu();
            h.set_entry_type(if entry.is_dir {
                EntryType::Directory
            } else {
                EntryType::Regular
            });
            h.set_size(0);
            h.set_mode(if entry.is_dir { 0o755 } else { 0o644 });
            h.set_mtime(0);
            h.set_cksum();
            let p = if entry.is_dir {
                format!("{}/", entry.rel_path.trim_end_matches('/'))
            } else {
                entry.rel_path.clone()
            };
            hb.append_data(&mut h, p, io::empty())?;
            let _ = hb.into_inner()?;
        }
        let header_bytes = cw.0.saturating_sub(1024);
        let data_blocks = if entry.is_dir || entry.size == 0 {
            0
        } else {
            entry.size.div_ceil(512) * 512
        };
        total += header_bytes + data_blocks;
    }
    Ok(total + 1024)
}

/// Safely extracts an uncompressed `.tar` reader into `dest_dir`, rejecting path traversal.
pub fn extract_tar_safe<R: Read>(reader: R, dest_dir: &Path) -> Result<u64> {
    fs::create_dir_all(dest_dir)?;
    let canonical_dest = dest_dir.canonicalize()?;
    let mut archive = Archive::new(reader);
    let mut extracted_files = 0u64;

    for entry_res in archive.entries()? {
        let mut entry = entry_res?;
        let entry_path = entry.path()?;

        // Reject absolute paths, root dirs, or `..` traversal components.
        for comp in entry_path.components() {
            match comp {
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(KordetError::UnsafeArchivePath(
                        entry_path.display().to_string(),
                    ));
                }
                Component::Normal(_) | Component::CurDir => {}
            }
        }

        let target = canonical_dest.join(&*entry_path);
        if entry.header().entry_type().is_dir() {
            fs::create_dir_all(&target)?;
        } else if entry.header().entry_type().is_file() {
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)?;
            }
            entry.unpack(&target)?;
            extracted_files += 1;
        }
    }

    Ok(extracted_files)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn test_virtual_tar_stream_exact_size_and_safe_extract() {
        let src = tempfile::tempdir().unwrap();
        let nested = src.path().join("clips").join("day1");
        fs::create_dir_all(&nested).unwrap();
        fs::write(src.path().join("notes.txt"), b"hello kordet").unwrap();
        fs::write(nested.join("shot01.bin"), vec![42u8; 2048]).unwrap();

        let entries = scan_directory_deterministic(src.path()).unwrap();
        let predicted = exact_virtual_tar_size(&entries).unwrap();

        let mut reassembled = Vec::new();
        let mut part_nums = Vec::new();
        let actual = stream_virtual_tar_chunks(&entries, 1024, |num, data| {
            part_nums.push(num);
            reassembled.extend_from_slice(&data);
            Ok(())
        })
        .unwrap();

        assert_eq!(actual, predicted);
        assert_eq!(actual as usize, reassembled.len());
        assert_eq!(part_nums.first(), Some(&1));

        let dst = tempfile::tempdir().unwrap();
        let count = extract_tar_safe(Cursor::new(reassembled), dst.path()).unwrap();
        assert_eq!(count, 2);
        assert_eq!(
            fs::read(dst.path().join("notes.txt")).unwrap(),
            b"hello kordet"
        );
        assert_eq!(
            fs::read(dst.path().join("clips/day1/shot01.bin")).unwrap(),
            vec![42u8; 2048]
        );
    }

    #[test]
    fn test_extract_rejects_traversal() {
        let mut tar_bytes = vec![0u8; 512];
        let name = b"../escape.txt";
        tar_bytes[..name.len()].copy_from_slice(name);
        tar_bytes[100..108].copy_from_slice(b"0000644\0"); // mode
        tar_bytes[108..116].copy_from_slice(b"0000000\0"); // uid
        tar_bytes[116..124].copy_from_slice(b"0000000\0"); // gid
        tar_bytes[124..136].copy_from_slice(b"00000000004\0"); // size = 4
        tar_bytes[136..148].copy_from_slice(b"00000000000\0"); // mtime
        tar_bytes[148..156].copy_from_slice(b"        "); // checksum placeholder
        tar_bytes[156] = b'0'; // regular file
        tar_bytes[257..263].copy_from_slice(b"ustar\0");
        tar_bytes[263..265].copy_from_slice(b"00");
        let cksum: u32 = tar_bytes.iter().map(|&b| u32::from(b)).sum();
        let ck_str = format!("{cksum:06o}\0 ");
        tar_bytes[148..156].copy_from_slice(ck_str.as_bytes());
        let mut data_block = vec![0u8; 512];
        data_block[..4].copy_from_slice(b"evil");
        tar_bytes.extend_from_slice(&data_block);
        tar_bytes.extend_from_slice(&vec![0u8; 1024]); // EOF trailer

        let dst = tempfile::tempdir().unwrap();
        let res = extract_tar_safe(Cursor::new(tar_bytes), dst.path());
        assert!(matches!(res, Err(KordetError::UnsafeArchivePath(_))));
    }
}
