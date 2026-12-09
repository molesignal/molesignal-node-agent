//! Kernel symbol addresses from `/proc/kallsyms` for probes that read a
//! kernel variable at the event (the address is patched into `.rodata`
//! before load).

/// Address of a built-in kernel symbol of any type (data symbols too).
/// `None` when absent, when only a module defines it, or when
/// `kptr_restrict` hides addresses (all zero).
pub fn symbol_addr_in(content: &str, name: &str) -> Option<u64> {
    content.lines().find_map(|line| {
        let mut words = line.split_whitespace();
        let (addr, _kind, sym) = (words.next()?, words.next()?, words.next()?);
        if sym != name || words.next().is_some() {
            return None;
        }
        u64::from_str_radix(addr, 16).ok().filter(|&a| a != 0)
    })
}

/// [`symbol_addr_in`] over the running kernel's `/proc/kallsyms`.
pub fn symbol_addr(name: &str) -> Option<u64> {
    let content = std::fs::read_to_string("/proc/kallsyms").ok()?;
    symbol_addr_in(&content, name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_data_symbols_and_rejects_hidden_or_module_ones() {
        let content = "ffffffffad19ef18 T sysctl_hung_task_timeout_secs\n\
                       ffffffffad000000 D jiffies\n\
                       ffffffffc0000000 d mod_var\t[some_mod]\n";
        assert_eq!(
            symbol_addr_in(content, "sysctl_hung_task_timeout_secs"),
            Some(0xffff_ffff_ad19_ef18)
        );
        assert_eq!(
            symbol_addr_in(content, "jiffies"),
            Some(0xffff_ffff_ad00_0000)
        );
        assert_eq!(symbol_addr_in(content, "mod_var"), None, "module symbol");
        assert_eq!(symbol_addr_in(content, "missing"), None);
        let hidden = "0000000000000000 D jiffies\n";
        assert_eq!(symbol_addr_in(hidden, "jiffies"), None, "kptr_restrict");
    }
}
