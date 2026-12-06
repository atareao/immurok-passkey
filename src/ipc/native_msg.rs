//! Native messaging framing: a native-endian `u32` length followed by a UTF-8
//! JSON payload.
//!
//! The browser side uses host byte order, so the header is encoded with
//! `to_ne_bytes` / decoded with `from_ne_bytes`.

use std::io::{self, Read, Write};

use crate::error::Error;

/// Maximum payload accepted by the protocol (1 MiB).
pub const MAX_MESSAGE_LEN: u32 = 1_048_576;

/// Reads one frame from `reader`.
///
/// Returns `Ok(None)` on a clean EOF before any header byte, and
/// [`Error::InvalidRequest`] for empty, oversized or truncated frames.
///
/// # Errors
///
/// Returns [`Error::InvalidRequest`] for protocol violations and
/// [`Error::HostInternal`] for underlying I/O failures.
pub fn read_frame<R: Read>(reader: &mut R) -> Result<Option<Vec<u8>>, Error> {
    let mut header = [0_u8; 4];
    match read_up_to(reader, &mut header).map_err(io_error)? {
        0 => return Ok(None),
        filled if filled < header.len() => {
            return Err(Error::InvalidRequest(format!(
                "truncated frame header ({filled}/4 bytes)"
            )));
        }
        _ => {}
    }

    let length = u32::from_ne_bytes(header);
    if length == 0 {
        return Err(Error::InvalidRequest(
            "empty native message frame".to_owned(),
        ));
    }
    if length > MAX_MESSAGE_LEN {
        // Do not allocate the declared payload.
        return Err(Error::InvalidRequest(format!(
            "native message too large: {length} bytes > {MAX_MESSAGE_LEN}"
        )));
    }

    let mut payload = vec![0_u8; length as usize];
    let filled = read_up_to(reader, &mut payload).map_err(io_error)?;
    if filled < payload.len() {
        return Err(Error::InvalidRequest(format!(
            "truncated frame payload ({filled}/{} bytes)",
            payload.len()
        )));
    }
    Ok(Some(payload))
}

/// Writes one frame to `writer` and flushes it.
///
/// # Errors
///
/// Returns [`Error::InvalidRequest`] for empty or oversized payloads and
/// [`Error::HostInternal`] when writing or flushing fails.
pub fn write_frame<W: Write>(writer: &mut W, payload: &[u8]) -> Result<(), Error> {
    if payload.is_empty() {
        return Err(Error::InvalidRequest(
            "refusing to write an empty frame".to_owned(),
        ));
    }
    let length = u32::try_from(payload.len()).map_err(|_| {
        Error::InvalidRequest(format!("response too large: {} bytes", payload.len()))
    })?;
    if length > MAX_MESSAGE_LEN {
        return Err(Error::InvalidRequest(format!(
            "response too large: {length} bytes > {MAX_MESSAGE_LEN}"
        )));
    }

    writer.write_all(&length.to_ne_bytes()).map_err(io_error)?;
    writer.write_all(payload).map_err(io_error)?;
    writer.flush().map_err(io_error)?;
    Ok(())
}

/// Fills `buffer` until full or EOF, returning the number of bytes read.
fn read_up_to<R: Read>(reader: &mut R, buffer: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0;
    while filled < buffer.len() {
        match reader.read(&mut buffer[filled..]) {
            Ok(0) => break,
            Ok(read) => filled += read,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(filled)
}

fn io_error(err: io::Error) -> Error {
    Error::HostInternal(format!("native messaging I/O: {err}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn framed(payload: &[u8]) -> Vec<u8> {
        let mut buffer = Vec::new();
        buffer.extend_from_slice(&(payload.len() as u32).to_ne_bytes());
        buffer.extend_from_slice(payload);
        buffer
    }

    /// Writer that counts how many times `flush` is called.
    struct CountingWriter {
        bytes: Vec<u8>,
        flushes: usize,
    }

    impl Write for CountingWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.bytes.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            self.flushes += 1;
            Ok(())
        }
    }

    #[test]
    fn roundtrip_read_then_write() {
        let payload = br#"{"id":"1","action":"get"}"#;
        let mut input = Cursor::new(framed(payload));
        let read = read_frame(&mut input).expect("read").expect("frame");
        assert_eq!(read, payload);

        let mut output = Vec::new();
        write_frame(&mut output, &read).expect("write");
        assert_eq!(output, framed(payload));
    }

    #[test]
    fn clean_eof_returns_none() {
        let mut input = Cursor::new(Vec::new());
        assert!(read_frame(&mut input).expect("eof").is_none());
    }

    #[test]
    fn zero_length_frame_is_rejected() {
        let mut input = Cursor::new(0_u32.to_ne_bytes().to_vec());
        let err = read_frame(&mut input).expect_err("empty");
        assert!(matches!(err, Error::InvalidRequest(message) if message.contains("empty")));
    }

    #[test]
    fn payload_of_exactly_one_mib_is_accepted() {
        let payload = vec![b'a'; MAX_MESSAGE_LEN as usize];
        let mut input = Cursor::new(framed(&payload));
        let read = read_frame(&mut input).expect("read").expect("frame");
        assert_eq!(read.len(), MAX_MESSAGE_LEN as usize);
    }

    #[test]
    fn payload_over_one_mib_is_rejected_without_allocating() {
        let mut input = Cursor::new((MAX_MESSAGE_LEN + 1).to_ne_bytes().to_vec());
        let err = read_frame(&mut input).expect_err("too large");
        assert!(matches!(err, Error::InvalidRequest(message) if message.contains("too large")));
    }

    #[test]
    fn truncated_header_is_rejected() {
        let mut input = Cursor::new(vec![1_u8, 2]);
        let err = read_frame(&mut input).expect_err("truncated header");
        assert!(
            matches!(err, Error::InvalidRequest(message) if message.contains("truncated frame header"))
        );
    }

    #[test]
    fn truncated_payload_is_rejected() {
        let mut bytes = 10_u32.to_ne_bytes().to_vec();
        bytes.extend_from_slice(b"1234");
        let mut input = Cursor::new(bytes);
        let err = read_frame(&mut input).expect_err("truncated payload");
        assert!(
            matches!(err, Error::InvalidRequest(message) if message.contains("truncated frame payload"))
        );
    }

    #[test]
    fn write_rejects_empty_payload() {
        let mut output = Vec::new();
        assert!(write_frame(&mut output, &[]).is_err());
        assert!(output.is_empty());
    }

    #[test]
    fn write_rejects_oversized_payload() {
        let mut output = Vec::new();
        let payload = vec![0_u8; MAX_MESSAGE_LEN as usize + 1];
        let err = write_frame(&mut output, &payload).expect_err("too large");
        assert!(matches!(err, Error::InvalidRequest(_)));
    }

    #[test]
    fn write_flushes_the_stream() {
        let mut writer = CountingWriter {
            bytes: Vec::new(),
            flushes: 0,
        };
        write_frame(&mut writer, b"{}").expect("write");
        assert_eq!(writer.flushes, 1);
        assert_eq!(writer.bytes, framed(b"{}"));
    }
}
