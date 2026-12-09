//! `/sys/class/net/*` sysfs parsing.
//!
//! Network interface discovery and per-interface statistics. The platform
//! reads sysfs directly (interface names, ifindex, driver name and the
//! `statistics/*` counters) rather than through ethtool netlink.

use std::path::Path;

use crate::PlatformError;

/// One network interface discovered under `/sys/class/net`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetInterface {
    pub name: String,
    pub ifindex: u32,
    /// Driver module name, when the interface has a backing device
    /// (`/sys/class/net/<iface>/device/driver`); `None` for virtual devices
    /// without a driver (loopback, bridges, ...).
    pub driver: Option<String>,
}

fn read_trimmed(root: &Path, rel: &std::path::PathBuf) -> Result<String, PlatformError> {
    let path = root.join(rel);
    std::fs::read_to_string(&path)
        .map(|s| s.trim().to_string())
        .map_err(|source| PlatformError::Read {
            path: path.clone(),
            source,
        })
}

/// List interfaces under `/sys/class/net` with their ifindex and driver.
pub fn list_net_interfaces(root: &Path) -> Result<Vec<NetInterface>, PlatformError> {
    let net_dir = root.join("sys/class/net");
    let mut ifaces = Vec::new();
    for entry in std::fs::read_dir(&net_dir).map_err(|source| PlatformError::Read {
        path: net_dir.clone(),
        source,
    })? {
        let entry = entry.map_err(|source| PlatformError::Read {
            path: net_dir.clone(),
            source,
        })?;
        // `/sys/class/net` also holds plain files (e.g. `bonding_masters`
        // written by the bonding module); only directories are interfaces.
        if !entry.path().is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();

        let ifindex_path = std::path::PathBuf::from("sys/class/net")
            .join(&name)
            .join("ifindex");
        let ifindex = read_trimmed(root, &ifindex_path)?
            .parse::<u32>()
            .map_err(|_| PlatformError::Malformed {
                path: root.join(&ifindex_path),
                detail: format!("non-numeric ifindex for {name}"),
            })?;

        let driver = net_driver_name(root, &name)?;
        ifaces.push(NetInterface {
            name,
            ifindex,
            driver,
        });
    }
    ifaces.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(ifaces)
}

/// Driver module name from the `/sys/class/net/<iface>/device/driver` symlink.
pub fn net_driver_name(root: &Path, iface: &str) -> Result<Option<String>, PlatformError> {
    let link = root.join("sys/class/net").join(iface).join("device/driver");
    match std::fs::read_link(&link) {
        Ok(target) => Ok(target.file_name().map(|s| s.to_string_lossy().to_string())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(source) => Err(PlatformError::Read { path: link, source }),
    }
}

/// Read one per-interface statistic counter (`statistics/<stat>`).
pub fn read_net_stat(root: &Path, iface: &str, stat: &str) -> Result<u64, PlatformError> {
    let rel = std::path::PathBuf::from("sys/class/net")
        .join(iface)
        .join("statistics")
        .join(stat);
    let content = read_trimmed(root, &rel)?;
    content
        .parse::<u64>()
        .map_err(|_| PlatformError::Malformed {
            path: root.join(&rel),
            detail: format!("non-numeric {stat} for {iface}"),
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn lists_interfaces_with_ifindex_and_driver() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().expect("tempdir");
        let base = dir.path().join("sys/class/net");
        std::fs::create_dir_all(base.join("eth0/device")).expect("mkdir");
        std::fs::create_dir_all(base.join("lo")).expect("mkdir");
        std::fs::write(base.join("eth0/ifindex"), "2\n").expect("ifindex");
        std::fs::write(base.join("lo/ifindex"), "1\n").expect("ifindex");
        // device/driver is a symlink whose basename is the driver module.
        symlink(
            "/sys/bus/pci/drivers/ixgbe",
            base.join("eth0/device/driver"),
        )
        .expect("driver symlink");

        let ifaces = list_net_interfaces(dir.path()).expect("list");
        assert_eq!(ifaces.len(), 2);
        assert_eq!(ifaces[0].name, "eth0");
        assert_eq!(ifaces[0].ifindex, 2);
        assert_eq!(ifaces[0].driver.as_deref(), Some("ixgbe"));
        // lo has no device/driver symlink.
        assert_eq!(ifaces[1].driver, None);
    }

    /// Regression (found on a bonding-enabled host): the bonding module
    /// writes the plain file `bonding_masters` into /sys/class/net; it is
    /// not an interface and must be skipped, not treated as a malformed
    /// ifindex read.
    #[cfg(unix)]
    #[test]
    fn plain_files_in_class_net_are_skipped() {
        let dir = tempfile::tempdir().expect("tempdir");
        let base = dir.path().join("sys/class/net");
        std::fs::create_dir_all(base.join("lo")).expect("mkdir");
        std::fs::write(base.join("lo/ifindex"), "1\n").expect("ifindex");
        std::fs::write(base.join("bonding_masters"), "bond0\n").expect("bonding file");

        let ifaces = list_net_interfaces(dir.path()).expect("list");
        assert_eq!(ifaces.len(), 1);
        assert_eq!(ifaces[0].name, "lo");
    }

    #[test]
    fn reads_net_stat() {
        let dir = tempfile::tempdir().expect("tempdir");
        let base = dir.path().join("sys/class/net/eth0/statistics");
        std::fs::create_dir_all(&base).expect("mkdir");
        std::fs::write(base.join("rx_dropped"), "100\n").expect("write");
        assert_eq!(
            read_net_stat(dir.path(), "eth0", "rx_dropped").expect("read"),
            100
        );
    }
}
