//! Kernel symbol resolution from `/proc/kallsyms`, backing kernel stack
//! symbolization.
//!
//! The table loads once (text symbols: `T`/`t`/`R` types), sorted by
//! address; a frame resolves via a floor lookup (`name/+offset module`,
//! e.g. `handle_mm_fault/+0x1f2 [kernel]`). Addresses below the first
//! symbol render as `unknown ksym-not-found`, and a missing/unreadable
//! kallsyms degrades to the
//! `[unknown]` symbol so stack dumps are never lost, only unresolved.
//!
//! The parsing half is a pure function over file contents (fixture-tested
//! anywhere); loading and lookup are plain Linux file reads.

use std::path::Path;
use std::sync::OnceLock;

use crate::PlatformError;

/// Default capacity hint for the symbol table.
pub const KSYM_MAX: usize = 300_000;

/// Maximum kernel stack depth resolved by default.
pub const KSYM_STACK_MAX_DEPTH: usize = 127;

/// One kallsyms entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KSym {
    pub addr: u64,
    pub name: String,
    /// `[kernel]` for built-in symbols, the module name otherwise.
    pub module: String,
}

/// Parse one `/proc/kallsyms` line into a symbol; `None` for non-text
/// lines (only `T`/`t`/`R` types are kept).
pub fn parse_kallsyms_line(line: &str) -> Option<KSym> {
    let words: Vec<&str> = line.split_whitespace().collect();
    if words.len() != 3 && words.len() != 4 {
        return None;
    }
    if !matches!(words[1], "T" | "t" | "R") {
        return None;
    }
    let addr = u64::from_str_radix(words[0], 16).ok()?;
    let module = if words.len() == 4 {
        words[3].to_string()
    } else {
        "[kernel]".to_string()
    };
    Some(KSym {
        addr,
        name: words[2].to_string(),
        module,
    })
}

/// Parse kallsyms contents into a table sorted by address. Malformed
/// lines are skipped (never fatal).
pub fn parse_kallsyms(content: &str) -> Vec<KSym> {
    let mut syms: Vec<KSym> = content.lines().filter_map(parse_kallsyms_line).collect();
    syms.sort_by_key(|s| s.addr);
    syms
}

/// A sorted kernel symbol table.
#[derive(Debug, Clone, Default)]
pub struct KSymTable {
    syms: Vec<KSym>,
    /// True when kallsyms failed to load (every frame -> `[unknown]`).
    degraded: bool,
}

impl KSymTable {
    /// Parse a table from kallsyms contents.
    pub fn from_content(content: &str) -> Self {
        Self {
            syms: parse_kallsyms(content),
            degraded: false,
        }
    }

    /// Load `/proc/kallsyms` (or `<root>/proc/kallsyms` for fixtures).
    pub fn load(root: &Path) -> Result<Self, PlatformError> {
        let path = root.join("proc/kallsyms");
        let content = std::fs::read_to_string(&path).map_err(|source| PlatformError::Read {
            path: path.clone(),
            source,
        })?;
        Ok(Self::from_content(&content))
    }

    /// The last symbol with `addr <= key` (floor lookup), or `None`.
    pub fn floor_sym(&self, key: u64) -> Option<&KSym> {
        // partition_point: first index with syms[i].addr > key; the floor
        // is the entry before it.
        let idx = self.syms.partition_point(|s| s.addr <= key);
        if idx == 0 {
            return None;
        }
        self.syms.get(idx - 1)
    }

    /// Address of a symbol by exact name.
    pub fn search_addr(&self, name: &str) -> Option<u64> {
        self.syms.iter().find(|s| s.name == name).map(|s| s.addr)
    }

    /// Resolve one address into a frame string (`name/+offset module`).
    pub fn resolve_frame(&self, addr: u64) -> String {
        if self.degraded {
            return "[unknown]".to_string();
        }
        match self.floor_sym(addr) {
            Some(sym) => format!("{}/+{} {}", sym.name, addr - sym.addr, sym.module),
            None => "unknown ksym-not-found".to_string(),
        }
    }

    /// Resolve kernel stack addresses into frame strings, innermost frame
    /// first (BPF stacks are stored innermost-first). Truncates to
    /// `max_depth`.
    pub fn resolve_stack(&self, stack: &[u64], max_depth: usize, reversed: bool) -> Vec<String> {
        let n = stack.len().min(max_depth);
        let mut frames: Vec<String> = stack[..n].iter().map(|&a| self.resolve_frame(a)).collect();
        if reversed {
            frames.reverse();
        }
        frames
    }
}

/// Process-wide kallsyms table: loads once on first use; a load failure
/// degrades to `[unknown]` frames (a warning case, never a lost stack).
static TABLE: OnceLock<KSymTable> = OnceLock::new();

fn table() -> &'static KSymTable {
    TABLE.get_or_init(|| {
        KSymTable::load(Path::new("/")).unwrap_or_else(|e| {
            eprintln!("ksym: failed to load kallsyms: {e}");
            KSymTable {
                syms: Vec::new(),
                degraded: true,
            }
        })
    })
}

/// Resolve kernel stack addresses into frame strings (innermost first),
/// loading the kallsyms table once per process.
pub fn ksym_stack_strs(stack: &[u64], max_depth: usize) -> Vec<String> {
    table().resolve_stack(stack, max_depth, false)
}

/// Resolve kernel stack addresses into frame strings (outermost first).
pub fn ksym_stack_strs_reversed(stack: &[u64], max_depth: usize) -> Vec<String> {
    table().resolve_stack(stack, max_depth, true)
}

/// Address of a kernel symbol by name (process-wide table).
pub fn ksym_search_addr(name: &str) -> Result<u64, PlatformError> {
    table()
        .search_addr(name)
        .ok_or_else(|| PlatformError::Malformed {
            path: std::path::PathBuf::from("/proc/kallsyms"),
            detail: format!("symbol {name:?} not found"),
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = "\
0000000000000000 A fixed_zero
ffffffffb1234567 T _stext
ffffffffb1234600 t do_one_initcall
ffffffffb1300000 T vfs_read
ffffffffb1400000 R rodata_start
ffffffffb1500000 T handle_mm_fault	[core]
ffffffffb9999999 T __x64_sys_read
";

    fn table() -> KSymTable {
        KSymTable::from_content(FIXTURE)
    }

    #[test]
    fn parses_text_symbols_only() {
        let syms = parse_kallsyms(FIXTURE);
        // A (absolute) and non-symbol lines are dropped; T/t/R kept.
        assert_eq!(syms.len(), 6);
        assert_eq!(syms[0].name, "_stext");
        assert_eq!(syms[0].module, "[kernel]");
        assert_eq!(syms[5].name, "__x64_sys_read");
        // Sorted by address.
        assert!(syms.windows(2).all(|w| w[0].addr <= w[1].addr));
    }

    #[test]
    fn module_tagged_symbols_keep_their_module() {
        let syms = parse_kallsyms(FIXTURE);
        let mm = syms.iter().find(|s| s.name == "handle_mm_fault").unwrap();
        assert_eq!(mm.module, "[core]");
    }

    #[test]
    fn floor_lookup_finds_the_last_symbol_at_or_below() {
        let t = table();
        // Inside handle_mm_fault (+0x1f2).
        let sym = t.floor_sym(0xffff_ffff_b150_01f2).unwrap();
        assert_eq!(sym.name, "handle_mm_fault");
        // Below the first text symbol: no floor.
        assert!(t.floor_sym(0x1000).is_none());
    }

    #[test]
    fn resolve_frame_uses_name_offset_module_format() {
        let t = table();
        assert_eq!(
            t.resolve_frame(0xffff_ffff_b150_01f2),
            "handle_mm_fault/+498 [core]"
        );
        assert_eq!(
            t.resolve_frame(0xffff_ffff_b130_0000),
            "vfs_read/+0 [kernel]"
        );
        assert_eq!(t.resolve_frame(0x1000), "unknown ksym-not-found");
    }

    #[test]
    fn resolve_stack_innermost_first_and_truncated() {
        let t = table();
        let stack = [
            0xffff_ffff_b150_01f2, // innermost
            0xffff_ffff_b130_0010,
            0xffff_ffff_b123_4600,
        ];
        let frames = t.resolve_stack(&stack, KSYM_STACK_MAX_DEPTH, false);
        assert_eq!(frames.len(), 3);
        assert!(frames[0].starts_with("handle_mm_fault/+"));
        assert!(frames[1].starts_with("vfs_read/+"));
        assert!(frames[2].starts_with("do_one_initcall/+"));

        // Reversed: outermost first.
        let reversed = t.resolve_stack(&stack, KSYM_STACK_MAX_DEPTH, true);
        assert!(reversed[0].starts_with("do_one_initcall/+"));

        // Depth cap.
        let capped = t.resolve_stack(&stack, 1, false);
        assert_eq!(capped.len(), 1);
    }

    #[test]
    fn degraded_table_yields_unknown_frames() {
        let t = KSymTable {
            syms: Vec::new(),
            degraded: true,
        };
        assert_eq!(t.resolve_frame(0xffff_ffff_b150_01f2), "[unknown]");
        assert_eq!(
            t.resolve_stack(&[1, 2, 3], 127, false),
            vec!["[unknown]"; 3]
        );
    }

    #[test]
    fn search_addr_by_name() {
        let t = table();
        assert_eq!(t.search_addr("vfs_read"), Some(0xffff_ffff_b130_0000));
        assert_eq!(t.search_addr("no_such_symbol"), None);
    }

    #[test]
    fn load_from_fixture_root() {
        let dir = tempfile::tempdir().expect("tempdir");
        let proc = dir.path().join("proc");
        std::fs::create_dir_all(&proc).expect("mkdir");
        std::fs::write(proc.join("kallsyms"), FIXTURE).expect("write");
        let t = KSymTable::load(dir.path()).expect("load");
        assert_eq!(t.search_addr("vfs_read"), Some(0xffff_ffff_b130_0000));
    }
}
