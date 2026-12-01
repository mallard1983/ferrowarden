//! Buffers for bytes that are, or carry, a secret: a request body or a header
//! value built for another service.
//!
//! What this is for: every copy of a secret that Ferrowarden itself makes is
//! wiped when it is dropped, and a buffer is never grown by reallocation
//! (which would leave the old block, secret and all, to the allocator). What
//! it cannot do: the HTTP library (reqwest, hyper) copies the bytes into its
//! own write buffer to send them, and that copy is outside our reach. Where a
//! secret is handed to the library, [`shared`] hands it a handle on **our**
//! buffer, so at least that one is wiped when the library lets go of it.

use axum::body::Bytes;
use reqwest::header::HeaderValue;
use serde::Serialize;
use std::io;
use zeroize::{Zeroize, Zeroizing};

/// A growable byte buffer that wipes whatever it leaves behind: dropped, or
/// replaced by a bigger block when it fills up.
pub struct WipingBuf(Zeroizing<Vec<u8>>);

impl WipingBuf {
    pub fn with_capacity(capacity: usize) -> Self {
        Self(Zeroizing::new(Vec::with_capacity(capacity)))
    }

    pub fn into_inner(self) -> Zeroizing<Vec<u8>> {
        self.0
    }
}

impl io::Write for WipingBuf {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.0.capacity() - self.0.len() < buf.len() {
            let wanted = (self.0.len() + buf.len()).max(self.0.capacity() * 2);
            let mut bigger = Zeroizing::new(Vec::with_capacity(wanted));
            bigger.extend_from_slice(&self.0);
            // The old block holds the start of the secret: wipe it now.
            self.0.zeroize();
            self.0 = bigger;
        }
        self.0.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// `value` as JSON in a buffer that is wiped on drop and never reallocated
/// without wiping. `capacity` is a guess of the size: a good one means no
/// growth at all.
pub fn json_bytes<T: Serialize + ?Sized>(
    value: &T,
    capacity: usize,
) -> Result<Zeroizing<Vec<u8>>, serde_json::Error> {
    let mut buf = WipingBuf::with_capacity(capacity);
    serde_json::to_writer(&mut buf, value)?;
    Ok(buf.into_inner())
}

/// The owner behind a [`Bytes`] handed to the HTTP library: when the library
/// drops its last handle, the buffer is wiped.
struct Owned(Zeroizing<Vec<u8>>);

impl AsRef<[u8]> for Owned {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

/// Hand `buf` to the HTTP library without a copy: the library holds a handle
/// on this very buffer, which is wiped when the last handle is dropped.
pub fn shared(buf: Zeroizing<Vec<u8>>) -> Bytes {
    Bytes::from_owner(Owned(buf))
}

/// A request body that is `buf`, wiped when the library drops it.
pub fn body(buf: Zeroizing<Vec<u8>>) -> reqwest::Body {
    reqwest::Body::from(shared(buf))
}

/// A header value that is `text` itself (not a copy), marked sensitive so the
/// library never prints it, wiped when the library drops it.
pub fn header_value(text: Zeroizing<String>) -> Result<HeaderValue, ()> {
    let mut text = text;
    let bytes = Zeroizing::new(std::mem::take(&mut *text).into_bytes());
    let mut value = HeaderValue::from_maybe_shared(shared(bytes)).map_err(|_| ())?;
    value.set_sensitive(true);
    Ok(value)
}

/// Wipe a request body the extractor has finished with, when nothing else
/// holds it (the usual case); otherwise it is left to whoever does.
pub fn wipe(body: Bytes) {
    if let Ok(mut unique) = body.try_into_mut() {
        unique.as_mut().zeroize();
    }
}

#[cfg(test)]
mod tests;
