use std::fmt::Debug;

use crate::{magic::base::EmptyDetector, tree::ROOT};

const DEFAULT_LIMIT: usize = 65_536;

pub(crate) trait MimeDetector: Send + Sync {
    fn detect(&self, content: &[u8], limit: usize) -> bool;
}

/// MIME struct holds information about a file format: the string representation
/// of the MIME type, the extension and the parent file format.
pub struct Mime {
    /// The string representation of the MIME type.
    pub mime: String,
    /// The aliases of the MIME type.
    pub aliases: Vec<String>,
    /// The extension of the file format.
    pub extension: String,
    detector: Box<dyn MimeDetector>,
    chilren: Vec<Mime>,
}

impl Mime {
    pub(crate) fn new<T>(mime: String, extension: String, detector: T) -> Self
    where
        for<'r> T: MimeDetector + 'r,
    {
        Mime {
            mime,
            aliases: Vec::new(),
            extension,
            detector: Box::new(detector),
            chilren: Vec::new(),
        }
    }

    pub(crate) fn aliases(mut self, aliases: Vec<&'static str>) -> Self {
        self.aliases = aliases.iter().map(|s| s.to_string()).collect();
        self
    }

    pub(crate) fn children(mut self, children: Vec<Mime>) -> Self {
        self.chilren = children;
        self
    }

    fn match_mime(&self, content: &[u8], limit: usize) -> Mime {
        for c in &self.chilren {
            if c.detector.detect(content, limit) {
                return c.match_mime(content, limit);
            }
        }

        self.clone()
    }
}

impl Debug for Mime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Mime")
            .field("mime", &self.mime)
            .field("aliases", &self.aliases)
            .field("extension", &self.extension)
            .finish()
    }
}

impl Clone for Mime {
    fn clone(&self) -> Self {
        Mime {
            mime: self.mime.clone(),
            aliases: self.aliases.clone(),
            extension: self.extension.clone(),
            detector: Box::new(EmptyDetector {}),
            chilren: self.chilren.clone(),
        }
    }
}

/// Detect the MIME type of the content using an explicit byte limit (`0` inspects the entire slice).
pub fn detect_with_limit(content: &[u8], limit: usize) -> Mime {
    let mut content = content;
    if limit > 0 && content.len() > limit {
        content = &content[..limit];
    }

    ROOT.match_mime(content, limit)
}

/// Detect the MIME type of the content.
/// If the content is larger than 65536 bytes, only the first 65536 bytes will be used.
pub fn detect(content: &[u8]) -> Mime {
    detect_with_limit(content, DEFAULT_LIMIT)
}

#[cfg(feature = "async")]
use tokio::io::{AsyncRead, AsyncReadExt};

#[cfg(feature = "async")]
/// Detect the MIME type of the content from an async reader.
/// Only up to the first 65536 bytes will be read.
pub async fn detect_from_async_reader<T: AsyncRead + Unpin>(reader: T) -> Mime {
    let limit = DEFAULT_LIMIT;
    let mut reader = reader;
    let mut content = Vec::new();
    let n = (&mut reader)
        .take(limit as u64)
        .read_to_end(&mut content)
        .await
        .unwrap_or(0);
    if n == 0 {
        return ROOT.clone();
    }

    ROOT.match_mime(&content, limit)
}

#[cfg(feature = "async")]
/// Detect the MIME type of the content.
/// Only up to the first 65536 bytes will be read.
pub async fn detech_from_reader<T: AsyncRead + Unpin>(reader: T) -> Mime {
    detect_from_async_reader(reader).await
}

#[cfg(feature = "sync")]
use std::io::Read;

#[cfg(feature = "sync")]
/// Detect the MIME type of the content from a synchronous reader.
/// Only up to the first 65536 bytes will be read.
pub fn detect_from_sync_reader<T: Read>(reader: T) -> Mime {
    let limit = DEFAULT_LIMIT;
    let mut reader = reader;
    let mut content = Vec::new();
    let n = reader
        .by_ref()
        .take(limit as u64)
        .read_to_end(&mut content)
        .unwrap_or(0);
    if n == 0 {
        return ROOT.clone();
    }

    ROOT.match_mime(&content, limit)
}

#[cfg(all(feature = "sync", not(feature = "async")))]
/// Detect the MIME type of the content.
/// If the content is larger than the rate limit, only the first `limit` bytes will be used.
/// The default limit is 65536 bytes.
pub fn detech_from_reader<T: Read>(reader: T) -> Mime {
    detect_from_sync_reader(reader)
}
