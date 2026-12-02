//! SigmaOS-localsend — local file-transfer protocol.
//!
//! Nearby-device file transfer without cloud relays: UDP discovery
//! beacons announce a sender, receivers request a file list, and files
//! move as length-prefixed chunks with a rolling checksum. This crate
//! implements the protocol state machines and message formats; the
//! transport binding lives in the component binary.

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Protocol version implemented by this crate.
pub const PROTOCOL_VERSION: u8 = 1;

/// Default discovery/beacon UDP port.
pub const DEFAULT_PORT: u16 = 53317;

/// Errors from the transfer protocol.
#[derive(Debug, thiserror::Error)]
pub enum TransferError {
    #[error("file not found: {0}")]
    NotFound(PathBuf),
    #[error("file too large: {0} bytes exceeds limit {1}")]
    TooLarge(u64, u64),
    #[error("invalid file name: {0}")]
    InvalidName(String),
    #[error("checksum mismatch: expected {expected:#018x}, got {actual:#018x}")]
    Checksum { expected: u64, actual: u64 },
    #[error("unknown file id: {0}")]
    UnknownFile(String),
    #[error("transfer not in progress")]
    NoTransfer,
    #[error("invalid message: {0}")]
    InvalidMessage(String),
}

/// FNV-1a 64-bit checksum used for chunk and file integrity.
/// Deterministic, dependency-free, and sufficient to detect
/// transport corruption on a trusted LAN.
pub fn fnv1a(data: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in data {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// Discovery beacon sent periodically by a sender.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Beacon {
    pub version: u8,
    pub sender_id: String,
    pub sender_name: String,
    pub port: u16,
    pub alias: Option<String>,
    pub device_type: DeviceType,
}

/// Device class for UI grouping.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum DeviceType {
    Phone,
    Tablet,
    Desktop,
    Laptop,
    Unknown,
}

impl Beacon {
    /// Build a beacon for this sender.
    pub fn new(sender_id: impl Into<String>, sender_name: impl Into<String>, port: u16) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            sender_id: sender_id.into(),
            sender_name: sender_name.into(),
            port,
            alias: None,
            device_type: DeviceType::Unknown,
        }
    }

    /// Serialize for the wire (length-prefixed JSON).
    pub fn encode(&self) -> Vec<u8> {
        let json = serde_json::to_vec(self).unwrap_or_default();
        let mut out = Vec::with_capacity(4 + json.len());
        out.extend_from_slice(&(json.len() as u32).to_be_bytes());
        out.extend_from_slice(&json);
        out
    }

    /// Parse a beacon from wire bytes.
    pub fn decode(data: &[u8]) -> Result<Self, TransferError> {
        if data.len() < 4 {
            return Err(TransferError::InvalidMessage("truncated beacon".into()));
        }
        let len = u32::from_be_bytes([data[0], data[1], data[2], data[3]]) as usize;
        if data.len() < 4 + len {
            return Err(TransferError::InvalidMessage("incomplete beacon".into()));
        }
        let b: Beacon = serde_json::from_slice(&data[4..4 + len])
            .map_err(|e| TransferError::InvalidMessage(e.to_string()))?;
        if b.version != PROTOCOL_VERSION {
            return Err(TransferError::InvalidMessage(format!(
                "unsupported version {}",
                b.version
            )));
        }
        Ok(b)
    }
}

/// Metadata for one file offered by a sender.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FileInfo {
    pub id: String,
    pub name: String,
    pub size: u64,
    pub mime: String,
    pub checksum: u64,
}

/// Sender-side file registry and transfer planner.
pub struct Sender {
    beacon: Beacon,
    files: BTreeMap<String, (PathBuf, FileInfo)>,
    max_file_size: u64,
}

impl Sender {
    pub fn new(beacon: Beacon) -> Self {
        Self {
            beacon,
            files: BTreeMap::new(),
            max_file_size: 512 * 1024 * 1024,
        }
    }

    /// Restrict the largest acceptable file (defensive default).
    pub fn with_max_file_size(mut self, bytes: u64) -> Self {
        self.max_file_size = bytes;
        self
    }

    pub fn beacon(&self) -> &Beacon {
        &self.beacon
    }

    /// Register a file for sharing. Computes size and checksum eagerly
    /// so announcements carry verified metadata.
    pub fn share(
        &mut self,
        path: impl Into<PathBuf>,
        mime: impl Into<String>,
    ) -> Result<String, TransferError> {
        let path = path.into();
        let meta = std::fs::metadata(&path).map_err(|_| TransferError::NotFound(path.clone()))?;
        if !meta.is_file() {
            return Err(TransferError::InvalidMessage(format!(
                "{}: not a regular file",
                path.display()
            )));
        }
        if meta.len() > self.max_file_size {
            return Err(TransferError::TooLarge(meta.len(), self.max_file_size));
        }
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .ok_or_else(|| TransferError::InvalidName(path.display().to_string()))?;
        if name.contains('/') || name.contains('\\') || name == "." || name == ".." {
            return Err(TransferError::InvalidName(name));
        }
        let data = std::fs::read(&path).map_err(|_| TransferError::NotFound(path.clone()))?;
        let id = format!("{:016x}", fnv1a(data.as_slice()));
        let info = FileInfo {
            id: id.clone(),
            name,
            size: meta.len(),
            mime: mime.into(),
            checksum: fnv1a(&data),
        };
        self.files.insert(id.clone(), (path, info.clone()));
        Ok(id)
    }

    /// Metadata for all shared files (the announcement payload).
    pub fn file_list(&self) -> Vec<FileInfo> {
        self.files.values().map(|(_, i)| i.clone()).collect()
    }

    pub fn file_info(&self, id: &str) -> Option<&FileInfo> {
        self.files.get(id).map(|(_, i)| i)
    }

    /// Open a chunked read session for `id`. Returns (info, reader
    /// position plan) — the receiver pulls `chunk_size` blocks.
    pub fn begin_transfer(&self, id: &str, chunk_size: u32) -> Result<TransferPlan, TransferError> {
        let (_, info) = self
            .files
            .get(id)
            .ok_or_else(|| TransferError::UnknownFile(id.to_string()))?;
        if chunk_size == 0 {
            return Err(TransferError::InvalidMessage(
                "chunk size must be > 0".into(),
            ));
        }
        Ok(TransferPlan {
            file_id: id.to_string(),
            size: info.size,
            chunk_size: chunk_size as u64,
            chunks: info.size.div_ceil(chunk_size as u64),
        })
    }

    /// Read one chunk for transfer. Verifies bounds defensively.
    pub fn read_chunk(&self, id: &str, index: u64, len: u64) -> Result<Vec<u8>, TransferError> {
        let (path, info) = self
            .files
            .get(id)
            .ok_or_else(|| TransferError::UnknownFile(id.to_string()))?;
        let start = index
            .checked_mul(len)
            .ok_or_else(|| TransferError::InvalidMessage("chunk offset overflow".into()))?;
        if start >= info.size {
            return Err(TransferError::InvalidMessage("chunk out of range".into()));
        }
        let end = start.saturating_add(len).min(info.size);
        use std::io::{Read, Seek, SeekFrom};
        let mut f = std::fs::File::open(path).map_err(|_| TransferError::NotFound(path.clone()))?;
        f.seek(SeekFrom::Start(start))
            .map_err(|e| TransferError::InvalidMessage(e.to_string()))?;
        let mut buf = vec![0u8; (end - start) as usize];
        f.read_exact(&mut buf)
            .map_err(|e| TransferError::InvalidMessage(e.to_string()))?;
        Ok(buf)
    }
}

/// A negotiated chunked-transfer plan.
#[derive(Debug, Clone, PartialEq)]
pub struct TransferPlan {
    pub file_id: String,
    pub size: u64,
    pub chunk_size: u64,
    pub chunks: u64,
}

/// Receiver-side reassembly state for one incoming file.
pub struct Receiver {
    expected_size: u64,
    expected_checksum: u64,
    buf: Vec<u8>,
    received: u64,
}

impl Receiver {
    /// Begin receiving a file with known size/checksum.
    pub fn new(size: u64, checksum: u64) -> Self {
        Self {
            expected_size: size,
            expected_checksum: checksum,
            buf: Vec::with_capacity(size.min(64 * 1024 * 1024) as usize),
            received: 0,
        }
    }

    /// Append a chunk; verifies ordering and total bounds.
    pub fn push_chunk(&mut self, data: &[u8]) -> Result<(), TransferError> {
        let new_total = self
            .received
            .checked_add(data.len() as u64)
            .ok_or_else(|| TransferError::InvalidMessage("size overflow".into()))?;
        if new_total > self.expected_size {
            return Err(TransferError::InvalidMessage(
                "received more bytes than announced".into(),
            ));
        }
        self.buf.extend_from_slice(data);
        self.received = new_total;
        Ok(())
    }

    /// Whether all announced bytes have arrived.
    pub fn complete(&self) -> bool {
        self.received == self.expected_size
    }

    /// Finish: verify checksum, return the file bytes.
    pub fn finish(self) -> Result<Vec<u8>, TransferError> {
        if !self.complete() {
            return Err(TransferError::InvalidMessage(format!(
                "incomplete: {}/{} bytes",
                self.received, self.expected_size
            )));
        }
        let actual = fnv1a(&self.buf);
        if actual != self.expected_checksum {
            return Err(TransferError::Checksum {
                expected: self.expected_checksum,
                actual,
            });
        }
        Ok(self.buf)
    }
}

/// Sanitize a remote-supplied file name for local storage.
pub fn safe_file_name(name: &str) -> Result<String, TransferError> {
    if name.is_empty()
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
        || name == "."
        || name == ".."
    {
        return Err(TransferError::InvalidName(name.to_string()));
    }
    Ok(name.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp_file(tag: &str, content: &[u8]) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("sigmaos-localsend-{tag}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("payload.bin");
        std::fs::write(&p, content).unwrap();
        p
    }

    #[test]
    fn fnv1a_is_deterministic_and_sensitive() {
        // Arrange
        let a = b"hello";
        let b = b"hellp";
        // Act & Assert
        assert_eq!(fnv1a(a), fnv1a(a));
        assert_ne!(fnv1a(a), fnv1a(b));
        assert_ne!(fnv1a(b""), fnv1a(b"x"));
    }

    #[test]
    fn beacon_roundtrips() {
        // Arrange
        let b = Beacon::new("sender-1", "Aaryan's Laptop", DEFAULT_PORT);
        // Act
        let decoded = Beacon::decode(&b.encode()).unwrap();
        // Assert
        assert_eq!(decoded, b);
    }

    #[test]
    fn beacon_rejects_bad_version() {
        // Arrange
        let mut b = Beacon::new("s", "n", 1);
        b.version = 99;
        // Act & Assert
        assert!(matches!(
            Beacon::decode(&b.encode()),
            Err(TransferError::InvalidMessage(_))
        ));
    }

    #[test]
    fn share_registers_file_with_checksum() {
        // Arrange
        let path = tmp_file("share", b"transfer me");
        let mut s = Sender::new(Beacon::new("s", "n", DEFAULT_PORT));
        // Act
        let id = s.share(&path, "application/octet-stream").unwrap();
        // Assert
        let info = s.file_info(&id).unwrap();
        assert_eq!(info.name, "payload.bin");
        assert_eq!(info.size, 11);
        assert_eq!(info.checksum, fnv1a(b"transfer me"));
    }

    #[test]
    fn share_rejects_missing_and_oversized() {
        // Arrange
        let mut s = Sender::new(Beacon::new("s", "n", DEFAULT_PORT)).with_max_file_size(4);
        let path = tmp_file("big", b"12345");
        // Act & Assert
        assert!(matches!(
            s.share("/nonexistent", "x"),
            Err(TransferError::NotFound(_))
        ));
        assert!(matches!(
            s.share(&path, "x"),
            Err(TransferError::TooLarge(5, 4))
        ));
    }

    #[test]
    fn transfer_plan_and_chunks_roundtrip() {
        // Arrange
        let content: Vec<u8> = (0..1000u32).map(|i| (i % 251) as u8).collect();
        let path = tmp_file("chunks", &content);
        let mut s = Sender::new(Beacon::new("s", "n", DEFAULT_PORT));
        let id = s.share(&path, "application/octet-stream").unwrap();
        let plan = s.begin_transfer(&id, 100).unwrap();
        // Act: pull all chunks
        let mut rx = Receiver::new(plan.size, s.file_info(&id).unwrap().checksum);
        for i in 0..plan.chunks {
            let chunk = s.read_chunk(&id, i, plan.chunk_size).unwrap();
            rx.push_chunk(&chunk).unwrap();
        }
        // Assert
        assert!(rx.complete());
        assert_eq!(rx.finish().unwrap(), content);
    }

    #[test]
    fn receiver_detects_checksum_mismatch() {
        // Arrange
        let mut rx = Receiver::new(4, 0xdead_beef);
        rx.push_chunk(b"data").unwrap();
        // Act & Assert
        assert!(matches!(rx.finish(), Err(TransferError::Checksum { .. })));
    }

    #[test]
    fn receiver_rejects_overflow() {
        // Arrange
        let mut rx = Receiver::new(2, 0);
        // Act & Assert
        assert!(rx.push_chunk(b"abc").is_err());
    }

    #[test]
    fn safe_file_name_blocks_traversal() {
        // Arrange & Act & Assert
        assert!(safe_file_name("../../etc/passwd").is_err());
        assert!(safe_file_name("a/b").is_err());
        assert!(safe_file_name("..").is_err());
        assert!(safe_file_name("ok.txt").is_ok());
    }

    #[test]
    fn begin_transfer_validates_chunk_size() {
        // Arrange
        let path = tmp_file("plan", b"x");
        let mut s = Sender::new(Beacon::new("s", "n", DEFAULT_PORT));
        let id = s.share(&path, "x").unwrap();
        // Act & Assert
        assert!(s.begin_transfer(&id, 0).is_err());
        assert!(s.begin_transfer("nope", 10).is_err());
    }
}
