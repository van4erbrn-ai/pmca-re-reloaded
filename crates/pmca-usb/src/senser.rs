//! Service-mode ("senser") transport, authentication and command layer.
//!
//! Byte-faithful port of `SonySenserDevice`, `SonySenserAuthDevice` and
//! `SonySenserCamera` from `pmca/usb/sony.py`.

use std::io::Write;

use pmca_core::keystore::{self, KeyId};
use pmca_core::sha1::sha1_faulty;
use sha2::{Digest, Sha256};

use crate::{Error, Result, UsbBackend};

/// Length of a single service-mode authentication key.
pub const SENSER_KEY_SIZE: usize = 0x200;

/// Number of authentication rounds (one key per round).
pub const SENSER_ROUNDS: usize = 3;

/// The service-mode key for one round and hash algorithm, from the key store.
fn senser_key(use_sha1: bool, round: usize) -> Result<Vec<u8>> {
    let id = match (use_sha1, round) {
        (true, 0) => KeyId::SenserSha1A,
        (true, 1) => KeyId::SenserSha1B,
        (true, 2) => KeyId::SenserSha1C,
        (false, 0) => KeyId::SenserSha256A,
        (false, 1) => KeyId::SenserSha256B,
        (false, 2) => KeyId::SenserSha256C,
        _ => return Err(Error::Senser("invalid authentication round".into())),
    };
    keystore::get(id).ok_or(Error::MissingKeys)
}

/// Size of the senser packet header in bytes.
pub const SENSER_HEADER_SIZE: usize = 12;

/// Transfer granularity the camera pads its responses to.
pub const SENSER_MIN_SIZE: usize = 0x200;

/// Maximum number of bytes read before the camera inserts a padding packet.
pub const SENSER_CHUNK_SIZE: usize = 0x8000;

/// Maximum payload carried by a single senser packet.
pub const SENSER_MAX_SIZE: usize = 0x100000;

/// Product id of the camera generation that uses the extended key handshake and
/// does not pad its senser responses.
pub const PID_SENSER_EXTENDED: u16 = 0x0336;

/// Vendor control request that starts the senser subsystem: `(request, value, index)`.
pub const VENDOR_REQUEST_START_SENSER: (u8, u16, u16) = (1, 0x37ff, 0xd7aa);

/// Vendor control request that stops the senser subsystem: `(request, value, index)`.
pub const VENDOR_REQUEST_STOP_SENSER: (u8, u16, u16) = (1, 0xc800, 0x2855);

/// Size of an authentication packet (2 + 2 + 0x200 bytes, big-endian).
pub const AUTH_PACKET_SIZE: usize = 4 + SENSER_KEY_SIZE;

/// Chunk size used for the terminal (serial console) endpoints.
pub const TERMINAL_CHUNK_SIZE: usize = 0x40;

/// Consecutive zero-length transfers after which a trace gives up.
const TRACE_EMPTY_LIMIT: usize = 64;

/// A senser reply as it arrived on the wire; see [`SenserDevice::trace_packet`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WireTrace {
    /// Length of every bulk transfer in order; `0` is a zero-length packet.
    pub transfers: Vec<usize>,
    /// All received bytes, concatenated.
    pub data: Vec<u8>,
    /// The transfer error that ended the trace, if one did.
    pub end: Option<String>,
}

/// Header prefixed to every senser packet (little-endian).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SenserPacketHeader {
    /// Number of payload bytes still to follow (may exceed [`SENSER_MAX_SIZE`]).
    pub size: u32,
    /// Target function / subsystem selector.
    pub p_func: u16,
    /// Request sequence number; the reply must echo it.
    pub sequence: u16,
    /// Protocol version (always `0`).
    pub version: u8,
    /// Micon type selector (always `0`).
    pub micon_type: u8,
    /// Offset type selector (always `0`).
    pub offset_type: u8,
    /// Result code, only meaningful in replies.
    pub response: u8,
}

impl SenserPacketHeader {
    /// Serializes the header.
    pub fn pack(&self) -> [u8; SENSER_HEADER_SIZE] {
        let mut out = [0u8; SENSER_HEADER_SIZE];
        out[0..4].copy_from_slice(&self.size.to_le_bytes());
        out[4..6].copy_from_slice(&self.p_func.to_le_bytes());
        out[6..8].copy_from_slice(&self.sequence.to_le_bytes());
        out[8] = self.version;
        out[9] = self.micon_type;
        out[10] = self.offset_type;
        out[11] = self.response;
        out
    }

    /// Parses a header from the start of `data`.
    pub fn unpack(data: &[u8]) -> Result<Self> {
        if data.len() < SENSER_HEADER_SIZE {
            return Err(Error::Protocol("senser packet shorter than its header"));
        }
        Ok(Self {
            size: u32::from_le_bytes([data[0], data[1], data[2], data[3]]),
            p_func: u16::from_le_bytes([data[4], data[5]]),
            sequence: u16::from_le_bytes([data[6], data[7]]),
            version: data[8],
            micon_type: data[9],
            offset_type: data[10],
            response: data[11],
        })
    }
}

/// Bulk endpoint addresses of the vendor-specific service interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SenserEndpoints {
    /// Bulk IN endpoint for senser packets.
    pub ep_in: u8,
    /// Bulk OUT endpoint for senser packets.
    pub ep_out: u8,
    /// Bulk IN endpoint of the debug terminal, if present.
    pub terminal_in: Option<u8>,
    /// Bulk OUT endpoint of the debug terminal, if present.
    pub terminal_out: Option<u8>,
}

/// Packet-level senser transport.
pub struct SenserDevice<B: UsbBackend> {
    backend: B,
    endpoints: SenserEndpoints,
    product_id: u16,
    sequence: u16,
}

impl<B: UsbBackend> SenserDevice<B> {
    /// Wraps `backend`; `product_id` selects the response padding behaviour.
    pub fn new(backend: B, endpoints: SenserEndpoints, product_id: u16) -> Self {
        Self { backend, endpoints, product_id, sequence: 1 }
    }

    /// Returns the wrapped backend.
    pub fn into_inner(self) -> B {
        self.backend
    }

    /// Asks the camera to leave service mode.
    pub fn stop(&mut self) {
        let (request, value, index) = VENDOR_REQUEST_STOP_SENSER;
        let _ = self.backend.vendor_request_out(request, value, index, &[]);
    }

    /// Padding size the camera aligns its replies to (`0` on newer models).
    fn min_size(&self) -> usize {
        if self.product_id == PID_SENSER_EXTENDED { 0 } else { SENSER_MIN_SIZE }
    }

    /// Reads exactly `n` bytes, looping over short transfers.
    fn read_all(&mut self, n: usize) -> Result<Vec<u8>> {
        let mut data = Vec::with_capacity(n);
        while data.len() < n {
            let chunk = self.backend.read(self.endpoints.ep_in, n - data.len())?;
            if chunk.is_empty() {
                return Err(Error::Protocol("senser read returned no data"));
            }
            data.extend_from_slice(&chunk);
        }
        data.truncate(n);
        Ok(data)
    }

    /// Sends a senser packet and streams the reply into `out`.
    pub fn send_packet(&mut self, p_func: u16, data: &[u8], out: &mut dyn Write) -> Result<u8> {
        self.write_request(p_func, data)?;

        let min_size = self.min_size();
        let response = loop {
            let padding = min_size.saturating_sub(SENSER_HEADER_SIZE);
            let d = self.read_all(SENSER_HEADER_SIZE + padding)?;
            let header = SenserPacketHeader::unpack(&d)?;
            if header.sequence != self.sequence {
                return Err(Error::Protocol("wrong senser sequence"));
            }
            out.write_all(&d[SENSER_HEADER_SIZE..]).map_err(|e| Error::Senser(e.to_string()))?;

            let mut done = padding;
            let data_len = (header.size as usize).min(SENSER_MAX_SIZE);
            let mut chunk_len = SENSER_CHUNK_SIZE - min_size;
            while done < data_len {
                let l = (data_len - done).min(chunk_len);
                let chunk = self.read_all(l)?;
                out.write_all(&chunk).map_err(|e| Error::Senser(e.to_string()))?;
                done += l;
                if l & (SENSER_MIN_SIZE - 1) == 0 {
                    self.backend.read(self.endpoints.ep_in, SENSER_MIN_SIZE)?;
                }
                chunk_len = SENSER_CHUNK_SIZE;
            }

            if (header.size as usize) <= SENSER_MAX_SIZE {
                break header.response;
            }
        };

        self.sequence = self.sequence.wrapping_add(1);
        Ok(response)
    }

    fn write_request(&mut self, p_func: u16, data: &[u8]) -> Result<()> {
        let mut rest = data;
        while !rest.is_empty() {
            let take = rest.len().min(SENSER_MAX_SIZE);
            let header = SenserPacketHeader {
                size: rest.len() as u32,
                p_func,
                sequence: self.sequence,
                ..Default::default()
            };
            let mut frame = Vec::with_capacity(SENSER_HEADER_SIZE + take);
            frame.extend_from_slice(&header.pack());
            frame.extend_from_slice(&rest[..take]);
            self.backend.write(self.endpoints.ep_out, &frame)?;
            rest = &rest[take..];
        }
        Ok(())
    }

    /// Diagnostic: sends a packet and records the reply exactly as the bulk
    /// transfers arrive.
    pub fn trace_packet(&mut self, p_func: u16, data: &[u8], limit: usize) -> Result<WireTrace> {
        self.write_request(p_func, data)?;
        let mut trace = WireTrace::default();
        let mut empty = 0;
        while trace.data.len() < limit && empty < TRACE_EMPTY_LIMIT {
            match self.backend.read(self.endpoints.ep_in, SENSER_CHUNK_SIZE) {
                Ok(chunk) => {
                    empty = if chunk.is_empty() { empty + 1 } else { 0 };
                    trace.transfers.push(chunk.len());
                    trace.data.extend_from_slice(&chunk);
                }
                Err(e) => {
                    trace.end = Some(e.to_string());
                    break;
                }
            }
        }
        self.sequence = self.sequence.wrapping_add(1);
        Ok(trace)
    }

    /// Convenience wrapper around [`send_packet`](Self::send_packet) that
    /// collects the reply in memory.
    pub fn send_packet_buffered(&mut self, p_func: u16, data: &[u8]) -> Result<(u8, Vec<u8>)> {
        let mut out = Vec::new();
        let response = self.send_packet(p_func, data, &mut out)?;
        Ok((response, out))
    }

    /// Reads pending debug-terminal output.
    pub fn read_terminal(&mut self) -> Vec<u8> {
        match self.endpoints.terminal_in {
            Some(ep) => self.backend.read(ep, TERMINAL_CHUNK_SIZE).unwrap_or_default(),
            None => Vec::new(),
        }
    }

    /// Writes `data` to the debug terminal in 0x40-byte chunks.
    pub fn write_terminal(&mut self, data: &[u8]) -> Result<()> {
        let ep = self
            .endpoints
            .terminal_out
            .ok_or(Error::Protocol("device has no terminal endpoint"))?;
        for chunk in data.chunks(TERMINAL_CHUNK_SIZE) {
            self.backend.write(ep, chunk)?;
        }
        Ok(())
    }
}

/// Authentication handshake performed before the senser interface accepts
/// commands.
pub struct SenserAuthDevice<B: UsbBackend> {
    backend: B,
    ep_in: u8,
    ep_out: u8,
    product_id: u16,
}

impl<B: UsbBackend> SenserAuthDevice<B> {
    /// Wraps `backend`; `product_id` selects the challenge variant.
    pub fn new(backend: B, ep_in: u8, ep_out: u8, product_id: u16) -> Self {
        Self { backend, ep_in, ep_out, product_id }
    }

    /// Returns the wrapped backend.
    pub fn into_inner(self) -> B {
        self.backend
    }

    /// Requests that the camera enter senser mode.
    pub fn start(&mut self) {
        let _ = self.request_start();
    }

    /// [`start`](Self::start), reporting the transfer's outcome.
    pub fn request_start(&mut self) -> Result<()> {
        let (request, value, index) = VENDOR_REQUEST_START_SENSER;
        self.backend.vendor_request_out(request, value, index, &[])
    }

    /// Requests that the camera leave senser mode.
    pub fn stop(&mut self) {
        let (request, value, index) = VENDOR_REQUEST_STOP_SENSER;
        let _ = self.backend.vendor_request_out(request, value, index, &[]);
    }

    /// Writes raw bytes to the auth OUT endpoint.
    pub fn write_raw(&mut self, data: &[u8]) -> Result<()> {
        self.backend.write(self.ep_out, data)
    }

    /// Reads raw bytes from the auth IN endpoint.
    pub fn read_raw(&mut self) -> Result<Vec<u8>> {
        let mut data = Vec::with_capacity(AUTH_PACKET_SIZE);
        while data.len() < AUTH_PACKET_SIZE {
            let chunk = self.backend.read(self.ep_in, AUTH_PACKET_SIZE - data.len())?;
            if chunk.is_empty() {
                return Err(Error::Protocol("auth read returned no data"));
            }
            data.extend_from_slice(&chunk);
        }
        data.truncate(AUTH_PACKET_SIZE);
        Ok(data)
    }

    /// Reads raw bytes with a timeout (for the probe window).
    pub fn read_raw_timeout(&mut self, _tmo: std::time::Duration) -> Result<Vec<u8>> {
        self.read_raw()
    }

    /// Sends one authentication packet and returns `(ret, payload)`.
    fn send_auth_packet(&mut self, cmd: u16, data: &[u8]) -> Result<(i32, Vec<u8>)> {
        if data.len() > SENSER_KEY_SIZE {
            return Err(Error::Protocol("auth payload exceeds packet size"));
        }
        let mut frame = vec![0u8; AUTH_PACKET_SIZE];
        frame[0..2].copy_from_slice(&(!cmd).to_be_bytes());
        frame[4..4 + data.len()].copy_from_slice(data);
        self.backend.write(self.ep_out, &frame)?;

        let response = self.read_auth_packet()?;
        let resp_cmd = u16::from_be_bytes([response[0], response[1]]);
        let salt = u16::from_be_bytes([response[2], response[3]]);
        let ret = i32::from(!resp_cmd) - i32::from(salt);
        Ok((ret, response[4..].to_vec()))
    }

    /// Reads exactly one authentication packet.
    fn read_auth_packet(&mut self) -> Result<Vec<u8>> {
        let mut data = Vec::with_capacity(AUTH_PACKET_SIZE);
        while data.len() < AUTH_PACKET_SIZE {
            let chunk = self.backend.read(self.ep_in, AUTH_PACKET_SIZE - data.len())?;
            if chunk.is_empty() {
                return Err(Error::Protocol("auth read returned no data"));
            }
            data.extend_from_slice(&chunk);
        }
        data.truncate(AUTH_PACKET_SIZE);
        Ok(data)
    }

    /// Runs the three-round challenge/response handshake.
    pub fn authenticate(&mut self) -> Result<()> {
        for round in 0..SENSER_ROUNDS {
            let (ret, challenge) = self.send_auth_packet(1, &[])?;
            let use_sha1 = match ret {
                2 => true,
                8 => false,
                9 if challenge.first() == Some(&2) => {
                    return Err(Error::SenserV2Unsupported);
                }
                other => {
                    return Err(Error::Senser(format!("invalid authentication response {other}")));
                }
            };

            let mut message = Vec::new();
            if self.product_id == PID_SENSER_EXTENDED {
                message.extend_from_slice(&challenge);
                message.extend_from_slice(&senser_key(use_sha1, round)?);
            } else {
                if challenge.len() < 4 {
                    return Err(Error::Protocol("authentication challenge too short"));
                }
                message.extend_from_slice(&challenge[..4]);
            }

            let mut reply = vec![1u8];
            if use_sha1 {
                reply.extend_from_slice(&sha1_faulty(&message));
            } else {
                reply.extend_from_slice(Sha256::digest(&message).as_slice());
            }

            let (ret, _) = self.send_auth_packet(3, &reply)?;
            if ret != 4 {
                return Err(Error::Senser(format!(
                    "authentication rejected in round {round} (response {ret})"
                )));
            }
        }

        let (ret, data) = self.send_auth_packet(5, &[])?;
        if ret != 6 {
            return Err(Error::Senser(format!("invalid authentication response {ret}")));
        }
        match data.first() {
            Some(1) => Ok(()),
            Some(&res) => Err(Error::Senser(format!("senser error {res}"))),
            None => Err(Error::Protocol("empty authentication result")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock::MockBackend;

    const EP_IN: u8 = 0x81;
    const EP_OUT: u8 = 0x02;

    fn endpoints() -> SenserEndpoints {
        SenserEndpoints {
            ep_in: EP_IN,
            ep_out: EP_OUT,
            terminal_in: Some(0x83),
            terminal_out: Some(0x04),
        }
    }

    fn reply(sequence: u16, response: u8, payload: &[u8], min_size: usize) -> Vec<u8> {
        let header = SenserPacketHeader {
            size: payload.len() as u32,
            p_func: 0,
            sequence,
            response,
            ..Default::default()
        };
        let mut d = header.pack().to_vec();
        d.extend_from_slice(payload);
        d.resize(min_size.max(SENSER_HEADER_SIZE), 0);
        d
    }

    #[test]
    fn header_round_trips() {
        let h = SenserPacketHeader {
            size: 0x1234_5678,
            p_func: 0xff01,
            sequence: 7,
            version: 1,
            micon_type: 2,
            offset_type: 3,
            response: 4,
        };
        assert_eq!(SenserPacketHeader::unpack(&h.pack()).unwrap(), h);
    }

    #[test]
    fn header_rejects_short_input() {
        assert!(SenserPacketHeader::unpack(&[0u8; 11]).is_err());
    }

    #[test]
    fn sends_header_and_payload_and_reads_padded_reply() {
        let mut backend = MockBackend::new();
        let mut r = reply(1, 1, b"\xaa\xbb", SENSER_MIN_SIZE);
        r.truncate(SENSER_MIN_SIZE);
        backend.queue_read(EP_IN, r);

        let mut dev = SenserDevice::new(backend, endpoints(), 0x02a9);
        let (res, data) = dev.send_packet_buffered(0x10, b"\x01\x02\x03").unwrap();
        assert_eq!(res, 1);
        assert_eq!(data.len(), SENSER_MIN_SIZE - SENSER_HEADER_SIZE);
        assert_eq!(&data[..2], b"\xaa\xbb");

        let backend = dev.into_inner();
        assert_eq!(backend.writes.len(), 1);
        assert_eq!(backend.writes[0].ep, EP_OUT);
        let expected_header =
            SenserPacketHeader { size: 3, p_func: 0x10, sequence: 1, ..Default::default() };
        assert_eq!(&backend.writes[0].data[..SENSER_HEADER_SIZE], &expected_header.pack());
        assert_eq!
