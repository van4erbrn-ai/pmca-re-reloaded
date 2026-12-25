pub struct BypassConfig {
    pub key_path: PathBuf,
    pub blob: Option<Vec<u8>>,
    pub blob_va: u64,
    pub tmo_read: Duration,
    pub skip_start: bool,
    pub skip_wait: bool,
}

pub struct ProbeHit {
    pub name: String,
    pub ep: u8,
    pub data: Vec<u8>,
    pub dt: Duration,
}

pub struct BypassReport {
    pub hop_ret: i32,
    pub step_ret: i32,
    pub jump_ret: i32,
    pub kick_ret: i32,
    pub hits: Vec<ProbeHit>,
}

pub fn run_bypass(backend: &mut impl UsbBackend, cfg: &BypassConfig) -> Result<BypassReport>
