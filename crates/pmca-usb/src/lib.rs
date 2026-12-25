//! # pmca-usb
//!
//! USB transport abstraction for PMCA-RE RELOADED.
//!
//! This crate is the hardware-integration layer that sits on top of the
//! hardware-independent [`pmca_core`]. It is a Rust port of the driver layer
//! in `pmca/usb/driver` plus the Sony device detection in `pmca/usb/sony.py`.
//!
//! ## Design
//!
//! * [`UsbBackend`] is the minimal transport trait: bulk `read`/`write` on an
//!   endpoint plus `reset`. Everything else is built on top of it, so the same
//!   protocol code runs against real hardware and against the in-memory
//!   [`mock::MockBackend`] used for tests.
//! * [`msc`] implements the USB Mass-Storage Bulk-Only Transport (CBW/CSW),
//!   the framing Sony cameras use in mass-storage mode.
//! * [`sony`] holds the vendor/product constants and the detection helpers.
//! * [`app_install`] ports the MTP application-install proxy: it tunnels a
//!   small message protocol through four vendor PTP operations and relays the
//!   camera's TLS traffic to the local install server during app installation.
//! * The real hardware backend ([`nusb_backend`], behind the default
//!   `hardware` feature) wraps `nusb`.
//! * On Windows, `scsi_passthrough` provides an alternative mass-storage
//!   transport that talks to the OS USBSTOR stack via
//!   `IOCTL_SCSI_PASS_THROUGH_DIRECT`. It is required for cameras in
//!   firmware-updater mode, whose bulk endpoints reject raw WinUSB Bulk-Only
//!   transfers.
//! * Also on Windows, `wpd` provides an alternative MTP transport built on
//!   Windows Portable Devices. Cameras in MTP and application-installation
//!   mode are claimed by the in-box `WUDFWpdMtp` driver, which denies raw
//!   endpoint access; WPD is the supported way to reach them, and using it
//!   removes the need to replace that driver with WinUSB by hand.
//! * [`winusb_install`], Windows only, binds WinUSB to the camera for the two
//!   modes where no such alternative exists — mass storage on the way into
//!   service mode, and service mode itself. It replaces the manual Zadig step
//!   the toolkit used to ask for, and undoes itself again afterwards.
//! * On macOS, `macos_capture` takes a mass-storage camera from the system's
//!   disk driver through IOKit's IOUSBLib capture (root only), the way libusb
//!   does it; the counterpart of the WinUSB binding.
//!
//!   These four are the crate's only `unsafe` code (platform FFI), confined to
//!   those modules; the rest of the crate is `#![deny(unsafe_code)]`. The one
//!   exception is a read-only service-manager query in [`host_services`].
//!
//! ## Testability without a camera
//!
//! All framing/detection logic is covered by unit tests driven by
//! [`mock::MockBackend`], which replays scripted endpoint responses. No
//! physical device or USB system library is required for `cargo test
//! --no-default-features`.

#![deny(unsafe_code)]
#![warn(missing_docs)]

pub mod app_install;
pub mod card_volume;
pub mod command;
#[cfg(feature = "hardware")]
pub mod discovery;
pub mod host_services;
#[cfg(all(target_os = "macos", feature = "hardware"))]
#[allow(unsafe_code)]
mod macos_capture;
pub mod mock;
pub mod msc;
pub mod mtp;
pub mod network;
#[cfg(feature = "hardware")]
pub mod nusb_backend;
pub mod platform_shell;
pub mod recycle_bin;
#[cfg(all(windows, feature = "hardware"))]
pub mod scsi_passthrough;
pub mod senser;
pub mod senser_bypass;
pub mod senser_camera;
pub mod sony;
pub mod sony_extcmd;
pub mod sony_remote;
pub mod sony_updater;
#[cfg(all(windows, feature = "hardware"))]
pub mod winusb_install;
#[cfg(not(all(windows, feature = "hardware")))]
#[path = "winusb_install/unsupported.rs"]
pub mod winusb_install;
#[cfg(all(windows, feature = "hardware"))]
pub mod wpd;

/// USB device class codes relevant to Sony cameras.
pub mod class {
    /// Still Image / PTP-MTP.
    pub const PTP: u8 = 6;
    /// Mass Storage.
    pub const MSC: u8 = 8;
    /// Vendor-specific (service / senser mode).
    pub const VENDOR_SPECIFIC: u8 = 255;
}

/// Transport-level errors.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A bulk transfer failed at the backend level.
    #[error("usb transfer failed: {0}")]
    Transfer(String),
    /// The device is bound to a driver that cannot carry raw USB transfers.
    #[error("the device is claimed by a driver that does not allow raw USB access: {0}")]
    Driver(String),
    /// The OS refused to open the device for lack of permission.
    #[error("permission to open the USB device was denied: {0}")]
    Permission(String),
    /// Another holder has claimed the interface.
    #[error("the USB interface is held by another program: {0}")]
    Busy(String),
    /// macOS hands the mass-storage interface only to a process run as root.
    #[error("taking the camera's mass-storage connection from macOS needs root")]
    NeedsRoot,
    /// A mass-storage camera is bound to `USBSTOR` but has no drive letter.
    #[error("the camera is bound to the mass-storage driver but exposes no drive")]
    NoMassStorageVolume,
    /// The camera is still in application-install mode.
    #[error("the camera is still in application-install mode")]
    AppInstallMode,
    /// The camera is in the USB mode "PC Remote" and cannot be switched to
    /// mass storage from there.
    #[error("the camera is in the USB mode \"PC Remote\", which cannot switch to mass storage")]
    RemoteMode,
    /// A bulk endpoint returned a STALL / halt condition.
    #[error("endpoint STALL condition")]
    Stall,
    /// The device returned a malformed or unexpected response.
    #[error("protocol error: {0}")]
    Protocol(&'static str),
    /// A mass-storage command failed with a non-zero CSW / SCSI status byte
    /// and no accompanying sense data.
    #[error("mass-storage command failed (SCSI status {status})")]
    MscStatus {
        /// The CSW / SCSI status byte returned by the device.
        status: u8,
    },
    /// A mass-storage command failed and the device returned sense data.
    #[error("mass-storage command failed (sense key {key:#04x}, ASC {asc:#04x}/{ascq:#04x})")]
    MscSense {
        /// SCSI sense key.
        key: u8,
        /// Additional sense code.
        asc: u8,
        /// Additional sense code qualifier.
        ascq: u8,
    },
    /// An MTP command failed with a non-OK PTP response code.
    #[error("MTP command failed in the {phase} phase (response code {code:#06x})")]
    PtpResponse {
        /// Which half of the exchange failed: `"write"` or `"read"`.
        phase: &'static str,
        /// The PTP response code returned by the device.
        code: u16,
    },
    /// The camera rejected the command as one it does not implement.
    #[error("the camera does not support this command")]
    Unsupported,
    /// The firmware updater reported a non-OK per-chunk status.
    #[error("firmware updater rejected the operation: {0}")]
    UpdaterStatus(String),
    /// A service-mode (senser) operation failed or was rejected.
    #[error("senser error: {0}")]
    Senser(String),
    /// No matching device was found.
    #[error("no device found")]
    NoDevice,
    /// No camera was found, but Windows lists a USB device it could not set up.
    #[error("a USB device is connected but Windows could not set it up: {0}")]
    EnumerationFailed(String),
    /// A camera is connected but in no USB data mode.
    #[error("the camera is connected but not in a USB data mode")]
    CameraNotReady,
    /// More than one candidate device was found.
    #[error("too many devices found")]
    TooManyDevices,
    /// The service-mode key material the user supplies is not loaded.
    #[error("the service-mode key material is not available")]
    MissingKeys,
    /// The camera uses the newer, RSA-signed service handshake ("Senser v2").
    #[error("this camera uses the newer, RSA-signed service mode that cannot be entered")]
    SenserV2Unsupported,
}

impl Error {
    /// A stable identifier for this kind of failure.
    pub fn code(&self) -> &'static str {
        match self {
            Error::Transfer(_) => "usb-transfer",
            Error::Driver(_) => "usb-driver",
            Error::Permission(_) => "usb-permission",
            Error::Busy(_) => "usb-busy",
            Error::NeedsRoot => "usb-needs-root",
            Error::NoMassStorageVolume => "usb-no-mass-storage-volume",
            Error::AppInstallMode => "usb-app-install-mode",
            Error::RemoteMode => "usb-remote-mode",
            Error::Stall => "usb-stall",
            Error::Protocol(_) => "usb-protocol",
            Error::MscStatus { .. } => "usb-msc-status",
            Error::MscSense { .. } => "usb-msc-sense",
            Error::PtpResponse { .. } => "usb-ptp-response",
            Error::Unsupported => "usb-unsupported",
            Error::UpdaterStatus(_) => "usb-updater-status",
            Error::Senser(_) => "usb-senser",
            Error::NoDevice => "usb-no-device",
            Error::EnumerationFailed(_) => "usb-enumeration-failed",
            Error::CameraNotReady => "usb-camera-not-ready",
            Error::TooManyDevices => "usb-too-many-devices",
            Error::MissingKeys => "missing-keys",
            Error::SenserV2Unsupported => "senser-rsa-unsupported",
        }
    }

    /// The variable part of the message, if this variant carries one.
    pub fn detail(&self) -> Option<String> {
        match self {
            Error::Transfer(s)
            | Error::UpdaterStatus(s)
            | Error::Senser(s)
            | Error::Driver(s)
            | Error::Permission(s)
            | Error::Busy(s)
            | Error::EnumerationFailed(s) => Some(s.clone()),
            Error::Protocol(s) => Some((*s).to_string()),
            Error::MscStatus { status } => Some(status.to_string()),
            Error::MscSense { key, asc, ascq } => {
                Some(format!("{key:#04x}/{asc:#04x}/{ascq:#04x}"))
            }
            Error::PtpResponse { phase, code } => Some(format!("{phase} {code:#06x}")),
            Error::Stall
            | Error::NeedsRoot
            | Error::Unsupported
            | Error::NoDevice
            | Error::CameraNotReady
            | Error::NoMassStorageVolume
            | Error::AppInstallMode
            | Error::RemoteMode
            | Error::TooManyDevices
            | Error::MissingKeys
            | Error::SenserV2Unsupported => None,
        }
    }
}

/// Convenience alias.
pub type Result<T> = std::result::Result<T, Error>;

/// Standard USB endpoint direction bit (set = device-to-host).
pub const ENDPOINT_IN: u8 = 0x80;

/// Minimal bulk USB transport used by all higher-level protocol code.
pub trait UsbBackend {
    /// Read up to `length` bytes from endpoint `ep` (an IN endpoint address).
    fn read(&mut self, ep: u8, length: usize) -> Result<Vec<u8>>;

    /// Write `data` to endpoint `ep` (an OUT endpoint address).
    fn write(&mut self, ep: u8, data: &[u8]) -> Result<()>;

    /// Clear a bulk endpoint's halt / STALL condition. Default: no-op.
    fn clear_halt(&mut self, _ep: u8) -> Result<()> {
        Ok(())
    }

    /// Reset / re-initialize the device state. Default: no-op.
    fn reset(&mut self) -> Result<()> {
        Ok(())
    }

    /// Issue a vendor-specific host-to-device control transfer.
    fn vendor_request_out(
        &mut self,
        _request: u8,
        _value: u16,
        _index: u16,
        _data: &[u8],
    ) -> Result<()> {
        Err(Error::Protocol("vendor control transfers are not supported by this backend"))
    }
}

impl<B: UsbBackend + ?Sized> UsbBackend for &mut B {
    fn read(&mut self, ep: u8, length: usize) -> Result<Vec<u8>> {
        (**self).read(ep, length)
    }

    fn write(&mut self, ep: u8, data: &[u8]) -> Result<()> {
        (**self).write(ep, data)
    }

    fn clear_halt(&mut self, ep: u8) -> Result<()> {
        (**self).clear_halt(ep)
    }

    fn reset(&mut self) -> Result<()> {
        (**self).reset()
    }

    fn vendor_request_out(
        &mut self,
        request: u8,
        value: u16,
        index: u16,
        data: &[u8],
    ) -> Result<()> {
        (**self).vendor_request_out(request, value, index, data)
    }
}
