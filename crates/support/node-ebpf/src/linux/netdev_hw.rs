//! RAII-owned `netdev_hw` probe: attach the `carrier_down_count_show` kprobe
//! and dump the per-interface software RX drop map. The map value is a plain
//! `u64` (no ABI struct), keyed by ifindex.

use libbpf_rs::skel::{OpenSkel, SkelBuilder};
use libbpf_rs::{Link, MapCore, MapFlags, OpenObject};

use super::{map_attach_err, map_load_err, netdev_hw_skel, skeleton_storage};
use crate::BpfError;

/// Loaded and attached `netdev_hw` probe.
///
/// Drop order (fields drop in declaration order): the kprobe link detaches
/// first, then the skeleton closes its map/FDs — the same RAII order as
/// [`super::OomProbe`].
pub struct NetdevHwProbe {
    // RAII-owned only: never read, but dropping the link detaches the kprobe
    // before the skeleton closes its map/FDs.
    #[allow(dead_code)]
    link: Link,
    // RAII-owned only: never read, but dropping it last closes the map/FD.
    #[allow(dead_code)]
    skel: netdev_hw_skel::NetdevHwSkel<'static>,
}

impl NetdevHwProbe {
    /// Load `bpf/netdev_hw.bpf.o` and attach the `carrier_down_count_show`
    /// kprobe.
    ///
    /// Failures: `BpfError::VerifierRejected` (with libbpf log),
    /// `BpfError::AttachTargetMissing` (kprobe symbol absent),
    /// `BpfError::KernelFeatureMissing` (BTF/tracefs/permissions).
    pub fn attach() -> Result<Self, BpfError> {
        let mut builder = netdev_hw_skel::NetdevHwSkelBuilder::default();
        if std::env::var_os("NODE_EBPF_LIBBPF_DEBUG").is_some() {
            builder.object_builder_mut().debug(true);
        }
        let open = builder
            .open(skeleton_storage::<OpenObject>())
            .map_err(|e| map_load_err("netdev_hw.bpf.o", e))?;
        let skel = open
            .load()
            .map_err(|e| map_load_err("netdev_hw.bpf.o", e))?;
        let link = skel
            .progs
            .carrier_down_count_show
            .attach_kprobe(false, "carrier_down_count_show")
            .map_err(|e| {
                map_attach_err(
                    "carrier_down_count_show",
                    "kprobe/carrier_down_count_show",
                    e,
                )
            })?;

        Ok(Self { link, skel })
    }

    /// Dump the whole `rx_sw_dropped_stats` map into `(ifindex, counter)`
    /// pairs.
    pub fn dump(&self) -> Result<Vec<(u32, u64)>, BpfError> {
        let map = &self.skel.maps.rx_sw_dropped_stats;
        let mut out = Vec::new();
        for key in map.keys() {
            if key.len() < 4 {
                continue;
            }
            let ifindex = u32::from_le_bytes([key[0], key[1], key[2], key[3]]);
            if let Some(bytes) = map
                .lookup(&key, MapFlags::ANY)
                .map_err(|e| map_load_err("rx_sw_dropped_stats", e))?
                && bytes.len() >= 8
            {
                let counter = u64::from_le_bytes(bytes[..8].try_into().unwrap());
                out.push((ifindex, counter));
            }
        }
        Ok(out)
    }
}
