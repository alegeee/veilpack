//! Folder scanning: which files should be scrubbed?
//!
//! - respects `.gitignore` / `.ignore` (even outside a git repo);
//! - skips hidden files and folders (`.git/`, `.env`, `.DS_Store`): a folder
//!   prepared for an LLM should not silently include them;
//! - skips binary files (NUL byte in the first 8 KB, the same heuristic git uses);
//! - returns paths SORTED, so placeholder numbering (`[EMAIL_1]`...) is
//!   identical across runs, file systems and machines.

use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use ignore::WalkBuilder;

use crate::error::{Result, VeilError};

/// How many leading bytes are inspected to decide "binary or text".
const SNIFF_LEN: u64 = 8 * 1024;

/// Result of a walk. Problems with single entries (permission denied,
/// broken symlink) don't abort the whole scan: they are reported here.
#[derive(Debug, Default)]
pub struct Walk {
    /// Text files to scrub, sorted.
    pub files: Vec<PathBuf>,
    /// Files skipped because they look binary, sorted.
    pub skipped_binary: Vec<PathBuf>,
    /// Entries that could not be read.
    pub errors: Vec<VeilError>,
}

/// True if the first 8 KB of the file contain a NUL byte.
pub fn is_binary(path: &Path) -> io::Result<bool> {
    let mut head = Vec::with_capacity(SNIFF_LEN as usize);
    File::open(path)?.take(SNIFF_LEN).read_to_end(&mut head)?;
    Ok(head.contains(&0))
}

/// Collect the text files under `root` (or `root` itself if it's a file).
pub fn walk(root: &Path) -> Result<Walk> {
    if !root.exists() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("{} does not exist", root.display()),
        )
        .into());
    }
    let mut result = Walk::default();
    // `require_git(false)`: honour `.gitignore` even in a plain folder.
    // `follow_links(false)` (the default, made explicit): a symlink can neither
    // create an infinite loop nor lead the scan outside the chosen folder.
    let walker = WalkBuilder::new(root)
        .require_git(false)
        .follow_links(false)
        .build();
    for entry in walker {
        let entry = match entry {
            Ok(entry) => entry,
            Err(err) => {
                result.errors.push(err.into());
                continue;
            }
        };
        if !entry.file_type().is_some_and(|t| t.is_file()) {
            continue;
        }
        match is_binary(entry.path()) {
            Ok(true) => result.skipped_binary.push(entry.into_path()),
            Ok(false) => result.files.push(entry.into_path()),
            Err(err) => result.errors.push(err.into()),
        }
    }
    result.files.sort();
    result.skipped_binary.sort();
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn write(root: &Path, rel: &str, content: &[u8]) {
        let path = root.join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }

    fn rel(root: &Path, paths: &[PathBuf]) -> Vec<String> {
        paths
            .iter()
            .map(|p| {
                p.strip_prefix(root)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/")
            })
            .collect()
    }

    #[test]
    fn walks_sorted_respecting_gitignore_hidden_and_binaries() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        // Created in non-alphabetical order on purpose.
        write(root, "z_last.log", b"a@x.io");
        write(root, "b/data.csv", b"email\na@x.io\n");
        write(root, "a.json", b"{}");
        write(root, "b/nested/deep.txt", b"text");
        write(root, ".gitignore", b"ignored.log\nbuild/\n");
        write(root, "ignored.log", b"secret");
        write(root, "build/out.txt", b"generated");
        write(root, ".env", b"API_KEY=abc");
        write(root, ".git/config", b"[core]");
        write(root, "logo.png", b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR");

        let walk = walk(root).unwrap();
        assert_eq!(
            rel(root, &walk.files),
            vec!["a.json", "b/data.csv", "b/nested/deep.txt", "z_last.log"]
        );
        assert_eq!(rel(root, &walk.skipped_binary), vec!["logo.png"]);
        assert!(walk.errors.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_are_not_followed_outside_the_root() {
        let outside = tempfile::tempdir().unwrap();
        write(outside.path(), "private.txt", b"a@x.io");
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "inside.txt", b"ok");
        std::os::unix::fs::symlink(outside.path(), dir.path().join("escape")).unwrap();
        std::os::unix::fs::symlink(dir.path(), dir.path().join("loop")).unwrap();

        let walk = walk(dir.path()).unwrap();
        assert_eq!(rel(dir.path(), &walk.files), vec!["inside.txt"]);
    }

    #[test]
    fn single_file_root_is_returned_as_is() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "one.log", b"hello");
        let file = dir.path().join("one.log");
        assert_eq!(walk(&file).unwrap().files, vec![file]);
    }

    #[test]
    fn missing_root_is_an_error() {
        let err = walk(Path::new("/definitely/not/here/veilpack")).unwrap_err();
        assert!(matches!(err, VeilError::Io(e) if e.kind() == io::ErrorKind::NotFound));
    }

    #[test]
    fn nul_after_8kb_is_not_sniffed() {
        // Same trade-off as git: only the head is inspected.
        let dir = tempfile::tempdir().unwrap();
        let mut content = vec![b'a'; 9000];
        content.push(0);
        write(dir.path(), "late_nul.txt", &content);
        assert!(!is_binary(&dir.path().join("late_nul.txt")).unwrap());
    }
}
