//! Experimental Senser v2 bypass for A7V / ILCE-7M5 (FW 2.00).
//!
//! Not part of the upstream protocol. Use at your own risk.

use std::path::Path;
use std::time::{Duration, Instant};

use rsa::pkcs1v15::Pkcs1v15Sign;
use rsa::pkcs8::DecodePrivateKey;
use rsa::RsaPrivateKey;
use sha2::{Digest, Sha256};

use crate::msc::MscDevice;
use crate::senser::{SenserAuthDevice, SenserPacketHeader};
use crate::{Error, Result, UsbBackend};

/// MSC PID for the A7V / ILCE-7M5 in mass-storage mode.
pub const MSC_PID: u16 = 0x0F4F;
/// Senser PID after promotion.
pub const SENSER_PID: u16 = 0x0336;

/// SHA-256 DigestInfo prefix (RFC 8017, section 9.2, Notes 1).
const SHA256_DIGEST_INFO_PREFIX: [u8; 19] = [
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
    0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20,
];

/// Configuration for the bypass run.
#[derive(Debug, Clone)]
pub struct BypassConfig {
    /// Path to the RSA-4096 private key PEM.
    pub key_path: std::path::PathBuf,
    /// Optional 4124-byte blob to write before StartSenser.
    pub blob: Option<Vec<u8>>,
    /// Virtual address where the blob is written.
    pub blob_va: u64,
    /// Per-read timeout for the probe window.
    pub tmo_read: Duration,
    /// Skip the StartSenser request.
    pub skip_start: bool,
    /// Skip waiting for GONE after StartSenser.
    pub skip_wait: bool,
}

impl Default for BypassConfig {
    fn default() -> Self {
        Self {
            key_path: std::path::PathBuf::new(),
            blob: None,
            blob_va: 0x0C00AB80,
            tmo_read: Duration::from_millis(25),
            skip_start: false,
            skip_wait: false,
        }
    }
}

/// A single probe hit in the window.
#[derive(Debug, Clone)]
pub struct ProbeHit {
    /// Candidate name (e.g. "memdump s16 v0").
    pub name: String,
    /// Endpoint address the response arrived on.
    pub ep: u8,
    /// Response bytes.
    pub data: Vec<u8>,
    /// Time since KICK.
    pub dt: Duration,
}

/// Result of the bypass run.
#[derive(Debug, Clone, Default)]
pub struct BypassReport {
    /// HOP return code.
    pub hop_ret: i32,
    /// STEP return code.
    pub step_ret: i32,
    /// JUMP return code.
    pub jump_ret: i32,
    /// KICK return code.
    pub kick_ret: i32,
    /// Probe hits in the window.
    pub hits: Vec<ProbeHit>,
}

/// Builds a SenserPacket header (12 bytes LE).
fn sph(size: u32, pfunc: u16, seq: u16, version: u8) -> [u8; 12] {
    let h = SenserPacketHeader {
        size,
        p_func: pfunc,
        sequence: seq,
        version,
        micon_type: 0,
        offset_type: 0,
        response: 0,
    };
    h.pack()
}

/// Builds a memdump packet: size=16, payload={base u32, size u32, pad u64}.
fn pkt_memdump(base: u32, size: u32, seq: u16, version: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(12 + 16);
    out.extend_from_slice(&sph(16, 0xFF03, seq, version));
    out.extend_from_slice(&base.to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&[0u8; 8]);
    out
}

/// Builds a ProductInfo packet: size=4, payload={cat u16, cmd u16}=0,0.
fn pkt_productinfo(seq: u16, version: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(12 + 4);
    out.extend_from_slice(&sph(4, 0x10, seq, version));
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

/// Builds an AdjustControl packet: size=4, payload={cat u16, cmd u16}.
fn pkt_adjctl(cat: u16, cmd: u16, seq: u16, version: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(12 + 4);
    out.extend_from_slice(&sph(4, 0x40, seq, version));
    out.extend_from_slice(&cat.to_le_bytes());
    out.extend_from_slice(&cmd.to_le_bytes());
    out
}

/// Writes the blob via MSC 0x7A.
fn msc_write_0x7a<B: UsbBackend>(
    backend: &mut B,
    ep_in: u8,
    ep_out: u8,
    addr: u64,
    body: &[u8],
) -> Result<()> {
    let mut blob = Vec::with_capacity(16 + body.len());
    blob.extend_from_slice(&(16u32 + body.len() as u32).to_le_bytes());
    blob.extend_from_slice(&0x04F0u16.to_le_bytes());
    blob.extend_from_slice(&0x0001u16.to_le_bytes());
    blob.extend_from_slice(&[0u8; 8]);
    blob.extend_from_slice(&addr.to_le_bytes());
    blob.extend_from_slice(&(body.len() as u64).to_le_bytes());
    blob.extend_from_slice(body);

    let mut msc = MscDevice::new(backend, ep_in, ep_out);
    let command = [0x7A, 0x01, 0, 0, 0, 0, 0, 0];
    let sense = msc.send_write_command(&command, &blob)?;
    if sense != (0, 0, 0) {
        return Err(Error::Protocol("MSC 0x7A write failed"));
    }
    Ok(())
}

/// Sends one auth packet and returns (ret, payload).
fn send_auth_packet<B: UsbBackend>(
    auth: &mut SenserAuthDevice<B>,
    cmd: u16,
    data: &[u8],
) -> Result<(i32, Vec<u8>)> {
    let mut frame = vec![0u8; 4 + 0x200];
    frame[0..2].copy_from_slice(&(!cmd).to_be_bytes());
    frame[4..4 + data.len()].copy_from_slice(data);
    auth.write_raw(&frame)?;
    let response = auth.read_raw()?;
    let resp_cmd = u16::from_be_bytes([response[0], response[1]]);
    let salt = u16::from_be_bytes([response[2], response[3]]);
    let ret = i32::from(!resp_cmd) - i32::from(salt);
    Ok((ret, response[4..].to_vec()))
}

/// Signs hostNonce || camNonce with RSA-4096 PKCS1v15-SHA256.
///
/// Computes the SHA-256 digest with this crate's `sha2` (0.11), prepends the
/// RFC 8017 DigestInfo prefix manually, and signs with `new_unprefixed()`.
/// This avoids the `Digest` trait-version conflict between `sha2 0.11` and
/// the `sha2 0.10` that `rsa 0.9` uses internally.
fn sign_nonce(key_path: &Path, host_nonce: &[u8], cam_nonce: &[u8]) -> Result<Vec<u8>> {
    let pem = std::fs::read_to_string(key_path)
        .map_err(|e| Error::Senser(format!("key read failed: {e}")))?;
    let key = RsaPrivateKey::from_pkcs8_pem(&pem)
        .or_else(|_| RsaPrivateKey::from_pkcs1_pem(&pem))
        .map_err(|e| Error::Senser(format!("key parse failed: {e}")))?;

    let mut msg = Vec::with_capacity(host_nonce.len() + cam_nonce.len());
    msg.extend_from_slice(host_nonce);
    msg.extend_from_slice(cam_nonce);

    let digest = Sha256::digest(&msg);
    let mut em = Vec::with_capacity(SHA256_DIGEST_INFO_PREFIX.len() + digest.len());
    em.extend_from_slice(&SHA256_DIGEST_INFO_PREFIX);
    em.extend_from_slice(&digest);

    let padding = Pkcs1v15Sign::new_unprefixed();
    key.sign(padding, &em)
        .map_err(|e| Error::Senser(format!("sign failed: {e}")))
}

/// Runs the bypass: optional blob, StartSenser, HOP/STEP/JUMP/KICK, then probe.
pub fn run_bypass<B: UsbBackend>(
    backend: &mut B,
    ep_in: u8,
    ep_out: u8,
    product_id: u16,
    cfg: &BypassConfig,
) -> Result<BypassReport> {
    let mut report = BypassReport::default();

    if let Some(blob) = &cfg.blob {
        msc_write_0x7a(backend, ep_in, ep_out, cfg.blob_va, blob)?;
    }

    let mut auth = SenserAuthDevice::new(backend, ep_in, ep_out, product_id);

    if !cfg.skip_start {
        let _ = auth.request_start();
    }

    let (hop_ret, hop_data) = send_auth_packet(&mut auth, 1, b"C")?;
    report.hop_ret = hop_ret;
    if hop_ret != 9 {
        return Err(Error::Senser(format!("HOP ret={hop_ret}")));
    }
    let _key_id = u32::from_le_bytes([
        hop_data[0x11], hop_data[0x12], hop_data[0x13], hop_data[0x14],
    ]);
    let cam_nonce = hop_data[0x15..0x35].to_vec();

    let host_nonce = Sha256::digest(
        b"poc".iter().chain(time_seed().iter()).copied().collect::<Vec<u8>>().as_slice(),
    );
    let mut step_data = Vec::with_capacity(8 + 32);
    step_data.extend_from_slice(&0x0006u16.to_le_bytes());
    step_data.extend_from_slice(&512u32.to_le_bytes());
    step_data.extend_from_slice(&host_nonce);
    let (step_ret, _) = send_auth_packet(&mut auth, 0x0A, &step_data)?;
    report.step_ret = step_ret;
    if step_ret != 0x0B {
        return Err(Error::Senser(format!("STEP ret={step_ret}")));
    }

    let sig = sign_nonce(&cfg.key_path, &host_nonce, &cam_nonce)?;
    let (jump_ret, _) = send_auth_packet(&mut auth, 0x0C, &sig)?;
    report.jump_ret = jump_ret;
    if jump_ret != 4 {
        return Err(Error::Senser(format!("JUMP ret={jump_ret}")));
    }

    let mut kick_data = vec![0u8; 0x200];
    kick_data[0] = 0xff;
    let (kick_ret, kick_resp) = send_auth_packet(&mut auth, 7, &kick_data)?;
    report.kick_ret = kick_ret;
    if kick_ret != 6 || kick_resp.first() != Some(&1) {
        return Err(Error::Senser(format!("KICK ret={kick_ret}")));
    }
    let t_kick = Instant::now();

    let candidates = [
        ("product s4 v0", pkt_productinfo(1, 0)),
        ("memdump s16 v0", pkt_memdump(0x0C017EB0, 0x20, 1, 0)),
        ("adjctl s4 v0", pkt_adjctl(0x0603, 1, 2, 0)),
        ("product s4 v1", pkt_productinfo(3, 1)),
        ("memdump s16 v1", pkt_memdump(0x0C017EB0, 0x20, 3, 1)),
        ("adjctl s4 v1", pkt_adjctl(0x0603, 1, 4, 1)),
    ];
    for (name, pkt) in candidates {
        let _ = auth.write_raw(&pkt);
        match auth.read_raw_timeout(cfg.tmo_read) {
            Ok(d) if !d.is_empty() => {
                report.hits.push(ProbeHit {
                    name: name.to_string(),
                    ep: ep_in,
                    data: d,
                    dt: t_kick.elapsed(),
                });
            }
            _ => {}
        }
    }

    Ok(report)
}

fn time_seed() -> [u8; 8] {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    now.as_nanos().to_le_bytes()[..8].try_into().unwrap_or([0u8; 8])
}
