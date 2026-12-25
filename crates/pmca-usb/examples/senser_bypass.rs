//! Experimental Senser v2 bypass example.
//!
//! Usage:
//!   cargo run -p pmca-usb --example senser_bypass -- --key analysis/keys/our_senser_private.pem
//!   cargo run -p pmca-usb --example senser_bypass -- --key ... --blob blob_4124.bin --blob-va 0x0C00AB80

use std::path::PathBuf;
use std::time::Duration;

use clap::Parser;
use pmca_usb::discovery::{self, CameraMode};
use pmca_usb::nusb_backend::NusbBackend;
use pmca_usb::senser_bypass::{run_bypass, BypassConfig};
use pmca_usb::class;

#[derive(Parser)]
struct Args {
    #[arg(long)]
    key: PathBuf,
    #[arg(long)]
    blob: Option<PathBuf>,
    #[arg(long, default_value = "0x0C00AB80")]
    blob_va: String,
    #[arg(long, default_value_t = 25)]
    tmo_read: u64,
    #[arg(long)]
    skip_start: bool,
    #[arg(long)]
    skip_wait: bool,
}

fn main() {
    let args = Args::parse();
    let blob = args.blob.map(|p| std::fs::read(p).expect("blob read"));
    let blob_va = u64::from_str_radix(args.blob_va.trim_start_matches("0x"), 16).unwrap_or(0x0C00AB80);

    let cfg = BypassConfig {
        key_path: args.key,
        blob,
        blob_va,
        tmo_read: Duration::from_millis(args.tmo_read),
        skip_start: args.skip_start,
        skip_wait: args.skip_wait,
    };

    let cameras = discovery::list_cameras().expect("list cameras");
    let camera = cameras
        .into_iter()
        .find(|c| c.mode == CameraMode::MassStorage || c.mode == CameraMode::Senser)
        .expect("no camera in MSC/Senser mode");

    let (mut backend, iface) =
        NusbBackend::open_class(&camera.device, class::MSC).expect("open MSC");

    let report = run_bypass(
        &mut backend,
        iface.ep_in,
        iface.ep_out,
        camera.device.product_id,
        &cfg,
    )
    .expect("bypass failed");

    println!("HOP={} STEP={} JUMP={} KICK={}", report.hop_ret, report.step_ret, report.jump_ret, report.kick_ret);
    for hit in &report.hits {
        println!("*** RESP 0x{:02x} <- {} @+{:.3}s len={} : {}", hit.ep, hit.name, hit.dt.as_secs_f64(), hit.data.len(), hex(&hit.data));
    }
}

fn hex(d: &[u8]) -> String {
    d.iter().map(|b| format!("{:02x}", b)).collect()
}
