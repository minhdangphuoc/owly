//! The extraction sandbox: a fresh staging directory that an upload is
//! written into, moved into the destination only once it's complete (SEC-1),
//! without overwriting anything there (SEC-2).
//!
//! Paths come from the extraction rules already validated, and only this
//! code creates anything in staging, so no entry in it can be a symlink or
//! lead outside it.

use std::io;
use std::path::{Path, PathBuf};

use tokio::fs;
use tokio::io::AsyncWriteExt;

use crate::proto::archive::extract::{RelPath, collision_name};

pub struct Staging {
    dir: tempfile::TempDir,
    dest: PathBuf,
    #[cfg(target_os = "linux")]
    dest_fd: std::fs::File,
    #[cfg(target_os = "linux")]
    _stage_fd: std::fs::File,
    #[cfg(target_os = "linux")]
    stage_path: PathBuf,
    file: Option<fs::File>,
    /// Top-level names, in the order they arrived.
    top: Vec<String>,
}

impl Staging {
    /// A staging directory inside `dest`, so moving out of it is a rename.
    pub async fn new(dest: &Path) -> io::Result<Self> {
        fs::create_dir_all(dest).await?;
        let dest = dest.to_path_buf();
        #[cfg(target_os = "linux")]
        let dest_fd = {
            use std::os::unix::fs::OpenOptionsExt;
            std::fs::OpenOptions::new().read(true)
                .custom_flags(nix::libc::O_DIRECTORY | nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC)
                .open(&dest)?
        };
        #[cfg(target_os = "linux")]
        let temp_parent = {
            use std::os::fd::AsRawFd;
            PathBuf::from(format!("/proc/self/fd/{}", dest_fd.as_raw_fd()))
        };
        #[cfg(not(target_os = "linux"))]
        let temp_parent = dest.clone();
        let dir = tokio::task::spawn_blocking({
            let dest = temp_parent;
            move || {
                let mut builder = tempfile::Builder::new();
                builder.prefix(".owly-staging-");
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    builder.permissions(std::fs::Permissions::from_mode(0o700));
                }
                builder.tempdir_in(dest)
            }
        })
        .await
        .map_err(io::Error::other)??;
        #[cfg(target_os = "linux")]
        let stage_fd = {
            use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
            let file = std::fs::OpenOptions::new().read(true)
                .custom_flags(nix::libc::O_DIRECTORY | nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC)
                .open(dir.path())?;
            let meta = file.metadata()?;
            if meta.uid() != nix::unistd::geteuid().as_raw() || meta.mode() & 0o077 != 0 {
                return Err(io::Error::new(io::ErrorKind::PermissionDenied, "staging directory was replaced"));
            }
            file
        };
        #[cfg(target_os = "linux")]
        let stage_path = {
            use std::os::fd::AsRawFd;
            PathBuf::from(format!("/proc/self/fd/{}", stage_fd.as_raw_fd()))
        };
        Ok(Staging {
            dir,
            dest,
            #[cfg(target_os = "linux")]
            dest_fd,
            #[cfg(target_os = "linux")]
            _stage_fd: stage_fd,
            #[cfg(target_os = "linux")]
            stage_path,
            file: None,
            top: Vec::new(),
        })
    }

    pub fn path(&self) -> &Path {
        self.dir.path()
    }

    fn join(&mut self, path: &RelPath) -> PathBuf {
        let first = &path.components()[0];
        if !self.top.contains(first) {
            self.top.push(first.clone());
        }
        #[cfg(target_os = "linux")]
        let mut out = self.stage_path.clone();
        #[cfg(not(target_os = "linux"))]
        let mut out = self.dir.path().to_path_buf();
        out.extend(path.components());
        out
    }

    pub async fn create_dir(&mut self, path: &RelPath) -> io::Result<()> {
        let path = self.join(path);
        fs::create_dir_all(path).await
    }

    pub async fn create_file(&mut self, path: &RelPath) -> io::Result<()> {
        let path = self.join(path);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).await?;
        }
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        options.mode(0o644);
        self.file = Some(options.open(path).await?);
        Ok(())
    }

    pub async fn write(&mut self, data: &[u8]) -> io::Result<()> {
        match &mut self.file {
            Some(file) => file.write_all(data).await,
            None => Err(io::Error::other("no file open")),
        }
    }

    pub async fn end_file(&mut self) -> io::Result<()> {
        if let Some(mut file) = self.file.take() {
            file.flush().await?;
        }
        Ok(())
    }

    /// Moves everything into the destination, renaming on collision, and
    /// returns where each top-level item ended up. Staging is removed.
    pub async fn finish(mut self) -> io::Result<Vec<PathBuf>> {
        self.end_file().await?;
        #[cfg(target_os = "linux")]
        let staging = self.stage_path.clone();
        #[cfg(not(target_os = "linux"))]
        let staging = self.dir.path().to_path_buf();
        #[cfg(target_os = "linux")]
        let dest = {
            use std::os::fd::AsRawFd;
            PathBuf::from(format!("/proc/self/fd/{}", self.dest_fd.as_raw_fd()))
        };
        #[cfg(not(target_os = "linux"))]
        let dest = self.dest.clone();
        let reported_dest = self.dest.clone();
        let top = std::mem::take(&mut self.top);
        tokio::task::spawn_blocking(move || {
            let mut moved = Vec::new();
            for name in top {
                let path = move_unique(&staging.join(&name), &dest, &name)?;
                moved.push(reported_dest.join(path.file_name().ok_or_else(|| io::Error::other("invalid saved path"))?));
            }
            Ok(moved)
        })
        .await
        .map_err(io::Error::other)?
        // `self.dir` is dropped here, removing staging and anything left in it.
    }
}

/// Renames `from` to `dest/name`, or the first free `name (n)`, never
/// replacing what's there (SEC-2).
fn move_unique(from: &Path, dest: &Path, name: &str) -> io::Result<PathBuf> {
    for n in 0..10_000 {
        let candidate = if n == 0 {
            name.to_string()
        } else {
            collision_name(name, n)
        };
        let to = dest.join(&candidate);
        match rename_noreplace(from, &to) {
            Ok(()) => return Ok(to),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(io::ErrorKind::AlreadyExists, "no free name"))
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
fn rename_noreplace(from: &Path, to: &Path) -> io::Result<()> {
    use nix::fcntl::{AT_FDCWD, RenameFlags, renameat2};
    renameat2(AT_FDCWD, from, AT_FDCWD, to, RenameFlags::RENAME_NOREPLACE).map_err(io::Error::from)
}

/// Where nix has no `renameat2` (musl), a hard link, which fails when `to`
/// exists, then the unlink of `from`.
#[cfg(all(target_os = "linux", not(target_env = "gnu")))]
fn rename_noreplace(from: &Path, to: &Path) -> io::Result<()> {
    std::fs::hard_link(from, to)?;
    std::fs::remove_file(from)
}

/// Without an atomic no-replace rename, check first. The race is with the
/// destination's owner, not with the sender.
#[cfg(not(target_os = "linux"))]
fn rename_noreplace(from: &Path, to: &Path) -> io::Result<()> {
    if std::fs::symlink_metadata(to).is_ok() {
        return Err(io::ErrorKind::AlreadyExists.into());
    }
    std::fs::rename(from, to)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn path(p: &str) -> RelPath {
        RelPath::parse(p).unwrap()
    }

    // spec: SEC-1, SEC-2
    #[tokio::test]
    async fn moves_into_place_without_overwriting() {
        let dest = tempfile::tempdir().unwrap();
        std::fs::write(dest.path().join("a.txt"), b"mine").unwrap();
        let mut s = Staging::new(dest.path()).await.unwrap();
        let staging = s.path().to_path_buf();
        assert!(std::fs::canonicalize(&staging).unwrap().starts_with(dest.path()));
        s.create_file(&path("a.txt")).await.unwrap();
        s.write(b"theirs").await.unwrap();
        s.create_dir(&path("d")).await.unwrap();
        s.create_file(&path("d/e/f")).await.unwrap();
        s.write(b"deep").await.unwrap();
        let moved = s.finish().await.unwrap();
        assert_eq!(
            moved,
            [dest.path().join("a (1).txt"), dest.path().join("d")]
        );
        assert_eq!(std::fs::read(dest.path().join("a.txt")).unwrap(), b"mine");
        assert_eq!(
            std::fs::read(dest.path().join("a (1).txt")).unwrap(),
            b"theirs"
        );
        assert_eq!(std::fs::read(dest.path().join("d/e/f")).unwrap(), b"deep");
        assert!(!staging.exists());
    }

    #[tokio::test]
    async fn dropping_discards_everything() {
        let dest = tempfile::tempdir().unwrap();
        let mut s = Staging::new(dest.path()).await.unwrap();
        s.create_file(&path("x")).await.unwrap();
        s.write(b"partial").await.unwrap();
        drop(s);
        assert_eq!(std::fs::read_dir(dest.path()).unwrap().count(), 0);
    }

    #[tokio::test]
    async fn never_replaces_a_file_in_staging() {
        let dest = tempfile::tempdir().unwrap();
        let mut s = Staging::new(dest.path()).await.unwrap();
        s.create_file(&path("x")).await.unwrap();
        assert_eq!(
            s.create_file(&path("x")).await.unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn staging_name_swap_does_not_redirect_writes() {
        use std::os::unix::fs::symlink;
        let dest = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let mut s = Staging::new(dest.path()).await.unwrap();
        let original = s.path().to_path_buf();
        let moved = dest.path().join("moved-stage");
        std::fs::rename(&original, &moved).unwrap();
        symlink(outside.path(), &original).unwrap();
        s.create_file(&path("x")).await.unwrap();
        s.write(b"safe").await.unwrap();
        s.end_file().await.unwrap();
        assert!(!outside.path().join("x").exists());
        assert_eq!(std::fs::read(moved.join("x")).unwrap(), b"safe");
        let result = s.finish().await.unwrap();
        assert_eq!(std::fs::read(&result[0]).unwrap(), b"safe");
    }
}
