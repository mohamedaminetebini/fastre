use memmap2::Mmap;
use rayon::prelude::*;
use std::collections::HashMap;
use std::path::Path;

pub struct Section {
    pub name: String,
    pub va: u32,
    pub vsize: u32,
    pub raw: u32,
    pub rsize: u32,
    pub exec: bool,
    pub write: bool,
}

pub struct Pe {
    map: Mmap,
    pub base: u64,
    pub size: u32,
    pub entry: u32,
    pub secs: Vec<Section>,
    dirs: Vec<(u32, u32)>,
    pub slots: Vec<u32>,
    pub ptrs: Vec<u64>,
    pub imports: HashMap<u32, String>,
    pub exports: HashMap<u32, String>,
    pub go_names: HashMap<u32, String>,
}

fn le32(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(o..o.checked_add(4)?)?.try_into().ok()?))
}
fn le16(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(o..o.checked_add(2)?)?.try_into().ok()?))
}
fn le64(b: &[u8], o: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(o..o.checked_add(8)?)?.try_into().ok()?))
}

impl Pe {
    pub fn open(path: &Path) -> Result<Pe, String> {
        let file = std::fs::File::open(path).map_err(|e| format!("cannot open {}: {e}", path.display()))?;
        let map = unsafe { Mmap::map(&file) }.map_err(|e| format!("cannot map {}: {e}", path.display()))?;
        let mut pe = Self::headers(map)?;
        pe.load_relocs();
        pe.load_imports();
        pe.exports = pe.export_names().into_iter().collect();
        pe.go_names = pe.load_go_names().unwrap_or_default();
        Ok(pe)
    }

    fn headers(map: Mmap) -> Result<Pe, String> {
        let bad = || "not a valid PE file".to_string();
        let b = &map[..];
        if b.get(..2) != Some(b"MZ") {
            return Err("not a Windows program (no MZ header)".into());
        }
        let pe = le32(b, 0x3c).ok_or_else(bad)? as usize;
        if b.get(pe..pe.saturating_add(4)) != Some(b"PE\0\0") {
            return Err(bad());
        }
        let opt = pe + 24;
        if le16(b, pe + 4) != Some(0x8664) || le16(b, opt) != Some(0x20b) {
            return Err("only 64-bit x86 Windows programs are supported".into());
        }
        let nsec = le16(b, pe + 6).ok_or_else(bad)? as usize;
        let secs_at = opt + le16(b, pe + 20).ok_or_else(bad)? as usize;
        let size = le32(b, opt + 56).ok_or_else(bad)?;
        if size >= 1 << 31 {
            return Err("programs of 2 GB or more in memory are not supported".into());
        }
        let ndirs = le32(b, opt + 108).ok_or_else(bad)?.min(16) as usize;
        let dirs = (0..16)
            .map(|i| if i < ndirs { Some((le32(b, opt + 112 + 8 * i)?, le32(b, opt + 116 + 8 * i)?)) } else { Some((0, 0)) })
            .collect::<Option<Vec<_>>>()
            .ok_or_else(bad)?;
        let mut secs = Vec::new();
        for i in 0..nsec {
            let o = secs_at + 40 * i;
            let name = b.get(o..o + 8).ok_or_else(bad)?;
            let f = |k| le32(b, o + k).ok_or_else(bad);
            secs.push(Section {
                name: String::from_utf8_lossy(name).trim_end_matches('\0').to_string(),
                vsize: f(8)?,
                va: f(12)?,
                rsize: f(16)?,
                raw: f(20)?,
                exec: f(36)? & 0x2000_0000 != 0,
                write: f(36)? & 0x8000_0000 != 0,
            });
        }
        secs.sort_by_key(|s| s.va);
        let (base, entry) = (le64(b, opt + 24).ok_or_else(bad)?, le32(b, opt + 16).ok_or_else(bad)?);
        Ok(Pe { map, base, size, entry, secs, dirs, slots: vec![], ptrs: vec![], imports: HashMap::new(), exports: HashMap::new(), go_names: HashMap::new() })
    }

    pub fn file_len(&self) -> usize {
        self.map.len()
    }

    pub fn content_hash(&self) -> u64 {
        const K: u64 = 0x9E37_79B9_7F4A_7C15;
        let mix = |h: u64, w: u64| (h ^ w).wrapping_mul(K).rotate_left(29);
        let parts: Vec<u64> = self
            .map
            .par_chunks(1 << 22)
            .map(|c| {
                let mut it = c.chunks_exact(8);
                let mut h = it.by_ref().fold(K, |h, w| mix(h, u64::from_le_bytes(w.try_into().unwrap())));
                for &x in it.remainder() {
                    h = mix(h, x as u64);
                }
                h
            })
            .collect();
        parts.iter().fold(self.map.len() as u64, |h, &p| mix(h, p))
    }

    pub fn section(&self, rva: u32) -> Option<&Section> {
        let i = self.secs.partition_point(|s| s.va <= rva);
        let s = &self.secs[i.checked_sub(1)?];
        (rva - s.va < s.vsize.max(s.rsize)).then_some(s)
    }

    pub fn is_exec(&self, rva: u32) -> bool {
        self.section(rva).is_some_and(|s| s.exec)
    }

    pub fn at(&self, rva: u32) -> &[u8] {
        let Some(s) = self.section(rva) else { return &[] };
        let len = if s.vsize == 0 { s.rsize } else { s.rsize.min(s.vsize) } as usize;
        let start = s.raw as usize;
        let end = (start + len).min(self.map.len());
        self.map.get(start + (rva - s.va) as usize..end).unwrap_or(&[])
    }

    pub fn u32(&self, rva: u32) -> Option<u32> {
        le32(self.at(rva), 0)
    }
    pub fn u64(&self, rva: u32) -> Option<u64> {
        le64(self.at(rva), 0)
    }

    pub fn cstr(&self, rva: u32) -> String {
        let b = self.at(rva);
        let b = &b[..b.len().min(4096)];
        String::from_utf8_lossy(&b[..b.iter().position(|&c| c == 0).unwrap_or(b.len())]).into_owned()
    }

    pub fn pointer(&self, slot: u32) -> Option<u32> {
        self.slots.binary_search(&slot).ok()?;
        self.to_rva(self.u64(slot)?)
    }

    pub fn to_rva(&self, va: u64) -> Option<u32> {
        va.checked_sub(self.base).filter(|&r| r < self.size as u64).map(|r| r as u32)
    }

    pub fn runtime_functions(&self) -> Vec<(u32, u32, u32)> {
        let (rva, size) = self.dirs[3];
        let b = self.at(rva);
        b[..b.len().min(size as usize)]
            .chunks_exact(12)
            .map(|c| (le32(c, 0).unwrap(), le32(c, 4).unwrap(), le32(c, 8).unwrap()))
            .filter(|&(s, e, _)| s != 0 && s < e && e <= self.size)
            .collect()
    }

    fn load_relocs(&mut self) {
        let (rva, size) = self.dirs[5];
        let mut slots = Vec::new();
        let b = self.at(rva);
        let mut b = &b[..b.len().min(size as usize)];
        while let (Some(page), Some(len)) = (le32(b, 0), le32(b, 4)) {
            let len = len as usize;
            if len < 8 || len > b.len() {
                break;
            }
            for e in b[8..len].chunks_exact(2) {
                let e = u16::from_le_bytes([e[0], e[1]]);
                if e >> 12 == 10 {
                    slots.push(page.wrapping_add((e & 0xfff) as u32));
                }
            }
            b = &b[len..];
        }
        slots.par_sort_unstable();
        slots.dedup();
        let mut ptrs: Vec<u64> =
            slots.par_iter().filter_map(|&s| Some(crate::index::pack(self.to_rva(self.u64(s)?)?, s as u64))).collect();
        ptrs.par_sort_unstable();
        self.slots = slots;
        self.ptrs = ptrs;
    }

    fn load_imports(&mut self) {
        let mut out = HashMap::new();
        for (dir, step, name, names, addrs) in [(1usize, 20u32, 12u32, 0u32, 16u32), (13, 32, 4, 16, 12)] {
            let (start, _) = self.dirs[dir];
            if start == 0 {
                continue;
            }
            for i in 0..4096u32 {
                let d = start.saturating_add(i * step);
                let (Some(n), Some(mut lookup), Some(iat)) =
                    (self.u32(d.saturating_add(name)), self.u32(d.saturating_add(names)), self.u32(d.saturating_add(addrs)))
                else {
                    break;
                };
                if n == 0 {
                    break;
                }
                if lookup == 0 {
                    lookup = iat;
                }
                let dll = self.cstr(n);
                for k in 0..65536u32 {
                    let Some(v) = self.u64(lookup.saturating_add(k * 8)).filter(|&v| v != 0) else { break };
                    let sym = if v >> 63 == 1 { format!("#{}", v & 0xffff) } else { self.cstr((v as u32).saturating_add(2)) };
                    out.insert(iat.saturating_add(k * 8), format!("{dll}!{sym}"));
                }
            }
        }
        self.imports = out;
    }

    pub fn is_go(&self) -> bool {
        self.secs.iter().any(|s| s.write && self.at(s.va).starts_with(b"\xff Go buildinf:"))
    }

    fn load_go_names(&self) -> Option<HashMap<u32, String>> {
        if !self.is_go() {
            return None;
        }
        let is_header = |b: &[u8]| matches!(b[0], 0xf0 | 0xf1) && b[1..] == [0xff, 0xff, 0xff, 0, 0, 1, 8];
        let find = |test: &dyn Fn(&[u8]) -> bool| {
            self.secs.iter().filter(|s| !s.exec).find_map(|s| Some(s.va + 8 * self.at(s.va).chunks_exact(8).position(test)? as u32))
        };
        let table = find(&is_header)?;
        let b = self.at(table);
        let field = |n: usize| le64(b, 8 + 8 * n);
        let text = match field(2)? {
            0 => {
                let module = find(&|b| b == (self.base + table as u64).to_le_bytes())?;
                self.to_rva(self.u64(module.checked_add(176)?)?)?
            }
            va => self.to_rva(va)?,
        };
        let names = table.checked_add(u32::try_from(field(3)?).ok()?)?;
        let funcs = b.get(usize::try_from(field(7)?).ok()?..)?;
        let count = usize::try_from(field(0)?).ok()?.min(funcs.len() / 8);
        let found: HashMap<u32, String> = (0..count)
            .filter_map(|i| {
                let at = text.checked_add(le32(funcs, 8 * i)?)?;
                let name = self.cstr(names.checked_add(le32(funcs, (le32(funcs, 8 * i + 4)? as usize).checked_add(4)?)?)?);
                (self.is_exec(at) && !name.is_empty() && !name.starts_with("go:")).then_some((at, name))
            })
            .collect();
        let known = self.runtime_functions();
        let agree = known.iter().filter(|r| found.contains_key(&r.0)).count();
        (known.is_empty() || agree * 2 > known.len()).then_some(found)
    }

    pub fn export_names(&self) -> Vec<(u32, String)> {
        let (d, size) = self.dirs[0];
        if d == 0 {
            return vec![];
        }
        let g = |o| self.u32(d.saturating_add(o));
        let (Some(n), Some(funcs), Some(names), Some(ords)) = (g(24), g(28), g(32), g(36)) else { return vec![] };
        let mut out = Vec::new();
        for i in 0..n.min(1 << 20) {
            let (Some(name), Some(ord)) = (self.u32(names.saturating_add(i * 4)), le16(self.at(ords.saturating_add(i * 2)), 0)) else { break };
            if let Some(f) = self.u32(funcs.saturating_add(ord as u32 * 4)) {
                if !(d..d.saturating_add(size)).contains(&f) {
                    out.push((f, self.cstr(name)));
                }
            }
        }
        out
    }
}
