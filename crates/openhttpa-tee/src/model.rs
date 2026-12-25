// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright 2026 The `OpenHTTPA` Foundation (openhttpa.org)

//! Naming the model a TEE serves (ADR-010).
//!
//! The server extends TDX register `RTMR3` with [`model_digest`] of its weights
//! before it serves them (`tdx::measure_model`). Quotes then carry
//! [`rtmr3_with_model`], which a client works out from its own copy of the model
//! or from a digest the model's publisher signed.

use std::fs::{self, File};
use std::io::{self, Read as _};
use std::path::{Path, PathBuf};

use sha2::{Digest as _, Sha384};

const DOMAIN: &[u8] = b"openhttpa model v1";

/// Digest of a model: a file, or a directory with all files below it.
///
/// It covers the relative paths and contents, in order of path. Links to files
/// are followed, as model caches use them.
///
/// # Errors
/// I/O errors, and [`io::ErrorKind::InvalidData`] for an empty directory, a link
/// to a directory, a special file, or a path that is not UTF-8.
pub fn model_digest(path: &Path) -> io::Result<[u8; 48]> {
    let mut files = Vec::new();
    if fs::metadata(path)?.is_dir() {
        list_files(path, path, &mut files)?;
    } else if fs::metadata(path)?.is_file() {
        let name = path.file_name().unwrap_or_default();
        files.push((utf8(Path::new(name))?, path.to_owned()));
    }
    if files.is_empty() {
        return Err(invalid("no files in", path));
    }
    files.sort();

    let mut hasher = Sha384::new_with_prefix(DOMAIN);
    let mut buffer = vec![0; 1 << 20];
    for (name, path) in files {
        hasher.update((name.len() as u64).to_be_bytes());
        hasher.update(name);
        // The contents get a digest of their own, so no length is needed.
        let mut contents = Sha384::new();
        let mut file = File::open(path)?;
        loop {
            match file.read(&mut buffer)? {
                0 => break,
                n => contents.update(&buffer[..n]),
            }
        }
        hasher.update(contents.finalize());
    }
    Ok(hasher.finalize().into())
}

/// The value of `RTMR3` in a guest that measured this model and nothing else.
#[must_use]
pub fn rtmr3_with_model(model_digest: &[u8; 48]) -> [u8; 48] {
    // The register starts as zeros. Extending it hashes the old value and the
    // new digest.
    Sha384::new()
        .chain_update([0; 48])
        .chain_update(model_digest)
        .finalize()
        .into()
}

fn list_files(root: &Path, dir: &Path, files: &mut Vec<(String, PathBuf)>) -> io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        let kind = fs::metadata(&path)?.file_type();
        if kind.is_file() {
            let name = path.strip_prefix(root).map_err(io::Error::other)?;
            files.push((utf8(name)?, path));
        } else if kind.is_dir() && !path.is_symlink() {
            list_files(root, &path, files)?;
        } else {
            return Err(invalid("neither a file nor a directory:", &path));
        }
    }
    Ok(())
}

fn utf8(path: &Path) -> io::Result<String> {
    let name = path.to_str().ok_or_else(|| invalid("not UTF-8:", path))?;
    Ok(name.to_owned())
}

fn invalid(what: &str, path: &Path) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("{what} {}", path.display()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn model(files: &[(&str, &str)]) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        for (name, contents) in files {
            let path = dir.path().join(name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, contents).unwrap();
        }
        dir
    }

    fn digest(files: &[(&str, &str)]) -> [u8; 48] {
        model_digest(model(files).path()).unwrap()
    }

    #[test]
    fn the_digest_covers_every_path_and_byte() {
        let base = digest(&[("config.json", "{}"), ("w/1.bin", "ab"), ("w/2.bin", "c")]);
        assert_eq!(
            base,
            digest(&[("w/2.bin", "c"), ("w/1.bin", "ab"), ("config.json", "{}")])
        );
        for other in [
            &[("config.json", "{}"), ("w/1.bin", "a"), ("w/2.bin", "bc")][..],
            &[("config.json", "{}"), ("w/1.bin", "c"), ("w/2.bin", "ab")],
            &[("config.json", "{}"), ("w/1.bin", "ab")],
            &[("config.json", "{}"), ("1.bin", "ab"), ("2.bin", "c")],
        ] {
            assert_ne!(base, digest(other));
        }
    }

    #[test]
    fn a_file_is_measured_like_a_directory_with_only_that_file() {
        let dir = model(&[("m.gguf", "weights")]);
        assert_eq!(
            model_digest(&dir.path().join("m.gguf")).unwrap(),
            model_digest(dir.path()).unwrap()
        );
    }

    #[test]
    fn what_cannot_be_measured_is_an_error() {
        assert!(model_digest(model(&[]).path()).is_err());
        assert!(model_digest(Path::new("/nonexistent")).is_err());
        assert!(model_digest(Path::new("/dev/null")).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn links_to_files_are_followed_and_links_to_directories_refused() {
        use std::os::unix::fs::symlink;
        let blobs = model(&[("blob", "weights")]);
        let dir = model(&[]);
        symlink(blobs.path().join("blob"), dir.path().join("m.gguf")).unwrap();
        assert_eq!(
            model_digest(dir.path()).unwrap(),
            digest(&[("m.gguf", "weights")])
        );
        symlink(blobs.path(), dir.path().join("more")).unwrap();
        assert!(model_digest(dir.path()).is_err());
    }
}
