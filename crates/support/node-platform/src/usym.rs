//! User-space stack symbolization: map an
//! address of a process to its executable mapping (`/proc/<pid>/maps`),
//! then to the ELF virtual address of that module and the function symbol
//! covering it (`.symtab`, else `.dynsym`).
//!
//! Modules are read through `/proc/<pid>/root` (container mount
//! namespaces) and cached by device + inode. Only ELF64 little-endian
//! (x86_64, aarch64) is parsed; symbol tables are read with bounded,
//! positioned reads, never the whole file. Unresolved frames render as
//! `module+0xoffset` (or the special mapping name, e.g. `[vdso]`).

use std::collections::HashMap;
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// Largest symbol + string table read per module.
const TABLE_CAP: u64 = 64 << 20;
/// Largest `/proc/<pid>/maps` read.
const MAPS_CAP: usize = 4 << 20;
/// Modules kept in the cache.
const CACHE_CAP: usize = 256;

const SHT_SYMTAB: u32 = 2;
const SHT_DYNSYM: u32 = 11;
const PT_LOAD: u32 = 1;
const STT_FUNC: u8 = 2;

/// One executable mapping of a process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mapping {
    pub start: u64,
    pub end: u64,
    pub offset: u64,
    pub path: String,
}

/// Executable mappings from `/proc/<pid>/maps` content.
pub fn parse_maps(content: &str) -> Vec<Mapping> {
    content
        .lines()
        .filter_map(|line| {
            let mut f = line.split_whitespace();
            let range = f.next()?;
            let perms = f.next()?;
            let offset = u64::from_str_radix(f.next()?, 16).ok()?;
            let _dev = f.next()?;
            let _inode = f.next()?;
            let path = f.collect::<Vec<_>>().join(" ");
            if !perms.contains('x') {
                return None;
            }
            let (start, end) = range.split_once('-')?;
            Some(Mapping {
                start: u64::from_str_radix(start, 16).ok()?,
                end: u64::from_str_radix(end, 16).ok()?,
                offset,
                path,
            })
        })
        .collect()
}

/// A program header load segment (file range -> virtual address).
#[derive(Debug, Clone, Copy)]
struct Load {
    offset: u64,
    vaddr: u64,
    filesz: u64,
}

/// Function symbols of one ELF module.
#[derive(Debug, Default)]
pub struct ElfSymbols {
    loads: Vec<Load>,
    /// (start, size, name offset) sorted by start.
    funcs: Vec<(u64, u64, u32)>,
    strtab: Vec<u8>,
}

fn u16_at(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(o..o + 2)?.try_into().ok()?))
}
fn u32_at(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?))
}
fn u64_at(b: &[u8], o: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(o..o + 8)?.try_into().ok()?))
}

fn read_at(file: &std::fs::File, offset: u64, len: u64) -> Option<Vec<u8>> {
    if len > TABLE_CAP {
        return None;
    }
    let mut buf = vec![0u8; len as usize];
    file.read_exact_at(&mut buf, offset).ok()?;
    Some(buf)
}

impl ElfSymbols {
    /// Parse an ELF64 LE file; `None` when it is not one or is malformed.
    pub fn parse(file: &std::fs::File) -> Option<Self> {
        let header = read_at(file, 0, 64)?;
        if &header[..4] != b"\x7fELF" || header[4] != 2 || header[5] != 1 {
            return None;
        }
        let phoff = u64_at(&header, 32)?;
        let shoff = u64_at(&header, 40)?;
        let (phentsize, phnum) = (u16_at(&header, 54)? as u64, u16_at(&header, 56)? as u64);
        let (shentsize, shnum) = (u16_at(&header, 58)? as u64, u16_at(&header, 60)? as u64);

        let mut out = ElfSymbols::default();
        let phdrs = read_at(file, phoff, phentsize * phnum)?;
        for i in 0..phnum as usize {
            let p = &phdrs[i * phentsize as usize..];
            if u32_at(p, 0)? == PT_LOAD {
                out.loads.push(Load {
                    offset: u64_at(p, 8)?,
                    vaddr: u64_at(p, 16)?,
                    filesz: u64_at(p, 32)?,
                });
            }
        }

        let shdrs = read_at(file, shoff, shentsize * shnum)?;
        let section = |i: usize| -> Option<(u32, u64, u64, u32, u64)> {
            let s = shdrs.get(i * shentsize as usize..(i + 1) * shentsize as usize)?;
            // (type, offset, size, link, entsize)
            Some((
                u32_at(s, 4)?,
                u64_at(s, 24)?,
                u64_at(s, 32)?,
                u32_at(s, 40)?,
                u64_at(s, 56)?,
            ))
        };
        let table = (0..shnum as usize)
            .filter_map(|i| section(i).map(|s| (i, s)))
            .find(|(_, s)| s.0 == SHT_SYMTAB)
            .or_else(|| {
                (0..shnum as usize)
                    .filter_map(|i| section(i).map(|s| (i, s)))
                    .find(|(_, s)| s.0 == SHT_DYNSYM)
            });
        if let Some((_, (_, sym_off, sym_size, link, entsize))) = table {
            let entsize = if entsize == 0 { 24 } else { entsize };
            let syms = read_at(file, sym_off, sym_size)?;
            let (_, str_off, str_size, _, _) = section(link as usize)?;
            out.strtab = read_at(file, str_off, str_size)?;
            // (start, alias rank, size, name offset).
            let mut funcs = Vec::new();
            for i in 0..(sym_size / entsize) as usize {
                let s = &syms[i * entsize as usize..];
                let name = u32_at(s, 0)?;
                let info = *s.get(4)?;
                let value = u64_at(s, 8)?;
                let size = u64_at(s, 16)?;
                if info & 0xf == STT_FUNC && value != 0 && name != 0 {
                    let underscores = out
                        .strtab
                        .get(name as usize..)
                        .map_or(0, |b| b.iter().take_while(|&&c| c == b'_').count());
                    funcs.push((value, (bind_rank(info >> 4), underscores), size, name));
                }
            }
            // Aliases share an address: keep the best name, as perf's
            // choose_best_symbol — global over weak over local, then fewer
            // leading underscores (`getppid`, not `__GI_getppid`), then
            // table order (stable sort).
            funcs.sort_by_key(|f| (f.0, f.1));
            funcs.dedup_by_key(|f| f.0);
            out.funcs = funcs
                .into_iter()
                .map(|(v, _, size, name)| (v, size, name))
                .collect();
        }
        Some(out)
    }

    /// Virtual address of a file offset (through the load segments).
    pub fn vaddr_of(&self, file_offset: u64) -> Option<u64> {
        self.loads
            .iter()
            .find(|l| file_offset >= l.offset && file_offset < l.offset + l.filesz)
            .map(|l| file_offset - l.offset + l.vaddr)
    }

    /// The function covering `vaddr` (a zero-size symbol covers up to the
    /// next one).
    pub fn lookup(&self, vaddr: u64) -> Option<&str> {
        let idx = self
            .funcs
            .partition_point(|f| f.0 <= vaddr)
            .checked_sub(1)?;
        let (start, size, name) = self.funcs[idx];
        let next = self.funcs.get(idx + 1).map_or(u64::MAX, |f| f.0);
        let covers = if size > 0 {
            vaddr < start + size
        } else {
            vaddr < next
        };
        if !covers {
            return None;
        }
        let bytes = self.strtab.get(name as usize..)?;
        let end = bytes.iter().position(|&b| b == 0)?;
        // Versioned names (`__libc_start_main@@GLIBC_2.34`): the bare name.
        let end = bytes[..end].iter().position(|&b| b == b'@').unwrap_or(end);
        std::str::from_utf8(&bytes[..end]).ok()
    }
}

/// Symbol binding preference (lower is better): STB_GLOBAL, STB_WEAK,
/// then STB_LOCAL and anything else.
fn bind_rank(bind: u8) -> u8 {
    match bind {
        1 => 0,
        2 => 1,
        _ => 2,
    }
}

/// Parsed modules by (device, inode); `None`: not an ELF64 LE file.
type ModuleCache = HashMap<(u64, u64), Option<Arc<ElfSymbols>>>;

/// Cached per-module symbolizer for process stacks.
pub struct UserSymbolizer {
    root: PathBuf,
    cache: Mutex<ModuleCache>,
}

impl UserSymbolizer {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            cache: Mutex::new(HashMap::new()),
        }
    }

    fn module(&self, pid: u32, path: &str) -> Option<Arc<ElfSymbols>> {
        let full = self
            .root
            .join(format!("proc/{pid}/root"))
            .join(path.trim_start_matches('/'));
        let file = std::fs::File::open(&full).ok()?;
        let meta = file.metadata().ok()?;
        let key = (meta.dev(), meta.ino());
        let mut cache = self.cache.lock().unwrap();
        if let Some(hit) = cache.get(&key) {
            return hit.clone();
        }
        if cache.len() >= CACHE_CAP {
            cache.clear();
        }
        let parsed = ElfSymbols::parse(&file).map(Arc::new);
        cache.insert(key, parsed.clone());
        parsed
    }

    /// Symbolize `addrs` (innermost first) of process `pid`.
    pub fn resolve(&self, pid: u32, addrs: &[u64]) -> Vec<String> {
        let maps = read_capped(&self.root.join(format!("proc/{pid}/maps")))
            .map(|c| parse_maps(&c))
            .unwrap_or_default();
        addrs
            .iter()
            .map(|&addr| {
                let Some(m) = maps.iter().find(|m| addr >= m.start && addr < m.end) else {
                    return format!("[unknown]+0x{addr:x}");
                };
                if !m.path.starts_with('/') {
                    return if m.path.is_empty() {
                        format!("[anon]+0x{addr:x}")
                    } else {
                        m.path.clone()
                    };
                }
                let file_offset = addr - m.start + m.offset;
                let base = Path::new(&m.path)
                    .file_name()
                    .map_or(m.path.clone(), |n| n.to_string_lossy().into_owned());
                self.module(pid, &m.path)
                    .and_then(|elf| {
                        let vaddr = elf.vaddr_of(file_offset)?;
                        elf.lookup(vaddr).map(demangle)
                    })
                    .unwrap_or_else(|| format!("{base}+0x{file_offset:x}"))
            })
            .collect()
    }
}

/// Readable name of a Rust (legacy `_ZN…h<hash>E` or v0 `_R…`) or C++
/// (`_Z…`) symbol, without the hash, parameters or return type (flame
/// graph frames, as perf / pyroscope show them); anything else unchanged.
pub fn demangle(name: &str) -> String {
    if let Ok(rust) = rustc_demangle::try_demangle(name) {
        return format!("{rust:#}");
    }
    if name.starts_with("_Z")
        && let Ok(sym) = cpp_demangle::Symbol::new(name)
        && let Ok(text) = sym.demangle(
            &cpp_demangle::DemangleOptions::new()
                .no_params()
                .no_return_type(),
        )
    {
        return text;
    }
    name.to_string()
}

fn read_capped(path: &Path) -> Option<String> {
    use std::io::Read;
    let mut buf = Vec::new();
    std::fs::File::open(path)
        .ok()?
        .take(MAPS_CAP as u64)
        .read_to_end(&mut buf)
        .ok()?;
    String::from_utf8(buf).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A minimal ELF64: one PT_LOAD (file 0x1000.. -> vaddr 0x401000..),
    /// a .symtab with `alpha` [0x401000, +0x20), zero-size `beta` at
    /// 0x401040 and `alias` at alpha's address, plus its .strtab.
    fn tiny_elf() -> Vec<u8> {
        let mut f = vec![0u8; 0x2000];
        f[..4].copy_from_slice(b"\x7fELF");
        f[4] = 2;
        f[5] = 1;
        let put16 =
            |f: &mut Vec<u8>, o: usize, v: u16| f[o..o + 2].copy_from_slice(&v.to_le_bytes());
        let put32 =
            |f: &mut Vec<u8>, o: usize, v: u32| f[o..o + 4].copy_from_slice(&v.to_le_bytes());
        let put64 =
            |f: &mut Vec<u8>, o: usize, v: u64| f[o..o + 8].copy_from_slice(&v.to_le_bytes());
        // phdr at 0x40, shdrs at 0x100 (3 entries of 64 bytes).
        put64(&mut f, 32, 0x40);
        put64(&mut f, 40, 0x100);
        put16(&mut f, 54, 56);
        put16(&mut f, 56, 1);
        put16(&mut f, 58, 64);
        put16(&mut f, 60, 3);
        put32(&mut f, 0x40, PT_LOAD);
        put64(&mut f, 0x40 + 8, 0x1000);
        put64(&mut f, 0x40 + 16, 0x401000);
        put64(&mut f, 0x40 + 32, 0x1000);
        // section 1: symtab at 0x400 (3 symbols), link -> section 2.
        let sh1 = 0x100 + 64;
        put32(&mut f, sh1 + 4, SHT_SYMTAB);
        put64(&mut f, sh1 + 24, 0x400);
        put64(&mut f, sh1 + 32, 4 * 24);
        put32(&mut f, sh1 + 40, 2);
        put64(&mut f, sh1 + 56, 24);
        // section 2: strtab at 0x600.
        let sh2 = 0x100 + 128;
        put32(&mut f, sh2 + 4, 3);
        put64(&mut f, sh2 + 24, 0x600);
        put64(&mut f, sh2 + 32, 28);
        f[0x600..0x616].copy_from_slice(b"\0alpha\0beta@@V1\0alias\0");
        // symbol 0 is null; 1: alpha FUNC, 2: beta FUNC size 0.
        put32(&mut f, 0x400 + 24, 1);
        f[0x400 + 24 + 4] = STT_FUNC;
        put64(&mut f, 0x400 + 24 + 8, 0x401000);
        put64(&mut f, 0x400 + 24 + 16, 0x20);
        put32(&mut f, 0x400 + 48, 7);
        f[0x400 + 48 + 4] = STT_FUNC;
        put64(&mut f, 0x400 + 48 + 8, 0x401040);
        // 3: alias, a GLOBAL FUNC at alpha's address, later in the table.
        put32(&mut f, 0x400 + 72, 16);
        f[0x400 + 72 + 4] = (1 << 4) | STT_FUNC;
        put64(&mut f, 0x400 + 72 + 8, 0x401000);
        put64(&mut f, 0x400 + 72 + 16, 0x20);
        f
    }

    #[test]
    fn rust_and_cpp_symbols_are_demangled() {
        assert_eq!(
            demangle("_ZN4core3fmt5write17h1d6f8e1f3c0a1b2cE"),
            "core::fmt::write"
        );
        assert_eq!(demangle("_RNvCs1234_7mycrate3foo"), "mycrate::foo");
        assert_eq!(demangle("_ZN3app6Worker3runEv"), "app::Worker::run");
        assert_eq!(
            demangle("_ZNSt6vectorIiSaIiEE9push_backERKi"),
            "std::vector<int, std::allocator<int> >::push_back"
        );
        assert_eq!(
            demangle("_ZN3app6KernelImE4spinEm"),
            "app::Kernel<unsigned long>::spin",
            "class template arguments keep instances apart"
        );
        assert_eq!(demangle("main.hotA"), "main.hotA", "Go names are plain");
        assert_eq!(demangle("getppid"), "getppid");
        assert_eq!(demangle("_Znotmangled"), "_Znotmangled");
    }

    #[test]
    fn maps_keep_executable_mappings() {
        let maps = parse_maps(
            "55d0a0000000-55d0a0001000 r--p 00000000 fd:00 123 /usr/bin/app\n\
             55d0a0001000-55d0a0005000 r-xp 00001000 fd:00 123 /usr/bin/app\n\
             7ffd1000-7ffd3000 r-xp 00000000 00:00 0 [vdso]\n",
        );
        assert_eq!(maps.len(), 2);
        assert_eq!(
            maps[0],
            Mapping {
                start: 0x55d0a0001000,
                end: 0x55d0a0005000,
                offset: 0x1000,
                path: "/usr/bin/app".into()
            }
        );
        assert_eq!(maps[1].path, "[vdso]");
    }

    #[test]
    fn elf_symbols_resolve_through_load_segments() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("tiny");
        std::fs::write(&path, tiny_elf()).unwrap();
        let elf = ElfSymbols::parse(&std::fs::File::open(&path).unwrap()).unwrap();
        assert_eq!(elf.vaddr_of(0x1010), Some(0x401010));
        assert_eq!(
            elf.lookup(0x401010),
            Some("alias"),
            "a global alias wins over a local one"
        );
        assert_eq!(elf.lookup(0x401030), None, "past alpha's size, before beta");
        assert_eq!(
            elf.lookup(0x401fff),
            Some("beta"),
            "zero-size symbol covers to the end; version suffix dropped"
        );
        assert_eq!(elf.lookup(0x400fff), None);
        std::fs::write(&path, b"not an elf").unwrap();
        assert!(ElfSymbols::parse(&std::fs::File::open(&path).unwrap()).is_none());
    }

    #[test]
    fn process_frames_symbolize_via_proc_root() {
        // Fake /proc/<pid>/{maps,root} under a temp root.
        let root = tempfile::tempdir().unwrap();
        let pid_dir = root.path().join("proc/42");
        std::fs::create_dir_all(pid_dir.join("root/opt")).unwrap();
        std::fs::write(pid_dir.join("root/opt/tiny"), tiny_elf()).unwrap();
        std::fs::write(
            pid_dir.join("maps"),
            "7f0000001000-7f0000002000 r-xp 00001000 fd:00 9 /opt/tiny\n7ffd1000-7ffd3000 r-xp 00000000 00:00 0 [vdso]\n",
        )
        .unwrap();
        let s = UserSymbolizer::new(root.path());
        let frames = s.resolve(42, &[0x7f0000001010, 0x7f0000001030, 0x7ffd1100, 0x1234]);
        assert_eq!(
            frames,
            vec!["alias", "tiny+0x1030", "[vdso]", "[unknown]+0x1234"]
        );
    }
}
