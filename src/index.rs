use crate::pe::Pe;
use iced_x86::{Code, Decoder, DecoderOptions, FlowControl, Instruction};
use rayon::prelude::*;
use std::io::Write;
use std::path::{Path, PathBuf};

pub const CALL: u64 = 0;
pub const JUMP: u64 = 1;
pub const ADDR: u64 = 2;
pub const MEM: u64 = 3;

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Range {
    pub begin: u32,
    pub end: u32,
    pub func: u32,
    pub found: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Source {
    pub path: u32,
    pub len: u32,
    pub line: u32,
    pub func: u32,
}

trait Pod: Copy {}
impl Pod for u64 {}
impl Pod for Range {}
impl Pod for Source {}

fn bytes<T: Pod>(v: &[T]) -> &[u8] {
    unsafe { std::slice::from_raw_parts(v.as_ptr().cast(), std::mem::size_of_val(v)) }
}

const MAGIC: u64 = u64::from_le_bytes(*b"FASTRE03");
const HEADER: usize = 48;
const KEEP: usize = 5;

pub struct Index {
    map: memmap2::Mmap,
    counts: [usize; 4],
}

impl Index {
    fn part<T: Pod>(&self, i: usize) -> &[T] {
        let sizes = [16, 8, 8, 16];
        let off = HEADER + (0..i).map(|k| self.counts[k] * sizes[k]).sum::<usize>();
        let b = &self.map[off..off + self.counts[i] * sizes[i]];
        assert!(std::mem::size_of::<T>() == sizes[i] && b.as_ptr().align_offset(std::mem::align_of::<T>()) == 0);
        unsafe { std::slice::from_raw_parts(b.as_ptr().cast(), self.counts[i]) }
    }
    pub fn hash(&self) -> u64 {
        u64::from_le_bytes(self.map[8..16].try_into().unwrap())
    }
    pub fn ranges(&self) -> &[Range] {
        self.part(0)
    }
    pub fn frags(&self) -> &[u64] {
        self.part(1)
    }
    pub fn xrefs(&self) -> &[u64] {
        self.part(2)
    }
    pub fn sources(&self) -> &[Source] {
        self.part(3)
    }

    fn load(file: &Path, hash: u64) -> Option<Index> {
        let f = std::fs::File::open(file).ok()?;
        let map = unsafe { memmap2::Mmap::map(&f) }.ok()?;
        let w = |i: usize| Some(u64::from_le_bytes(map.get(i * 8..i * 8 + 8)?.try_into().ok()?));
        if w(0)? != MAGIC || w(1)? != hash {
            return None;
        }
        let counts = [w(2)? as usize, w(3)? as usize, w(4)? as usize, w(5)? as usize];
        let want = [16usize, 8, 8, 16].iter().zip(counts).try_fold(HEADER, |a, (s, c)| a.checked_add(s.checked_mul(c)?))?;
        (want == map.len()).then_some(Index { map, counts })
    }

    pub fn open(pe: &Pe, cache: &Path, stem: &str, log: &dyn Fn(String)) -> Result<(Index, bool), String> {
        let hash = pe.content_hash();
        let stem: String = stem.chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '_' }).take(40).collect();
        let file = cache.join(format!("{stem}-{hash:016x}.idx"));
        if let Some(i) = Self::load(&file, hash) {
            return Ok((i, false));
        }
        let io = |e: std::io::Error| format!("cannot save the index in {}: {e}", cache.display());
        std::fs::create_dir_all(cache).map_err(io)?;
        let built = build(pe, log);
        let tmp: PathBuf = cache.join(format!("{stem}-{hash:016x}.{}.tmp", std::process::id()));
        let write = || -> std::io::Result<()> {
            let mut f = std::fs::File::create(&tmp)?;
            let head = [MAGIC, hash, built.ranges.len() as u64, built.frags.len() as u64, built.xrefs.len() as u64, built.sources.len() as u64];
            for part in [bytes(&head), bytes(&built.ranges), bytes(&built.frags), bytes(&built.xrefs), bytes(&built.sources)] {
                f.write_all(part)?;
            }
            Ok(())
        };
        let done = write().and_then(|_| std::fs::rename(&tmp, &file));
        if done.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        prune(cache);
        match Self::load(&file, hash) {
            Some(i) => Ok((i, true)),
            None => Err(done.err().map_or_else(|| "the saved index could not be read back".into(), io)),
        }
    }

    pub fn range_at(&self, rva: u32) -> Option<&Range> {
        range_at(self.ranges(), rva)
    }

    pub fn pieces(&self, func: u32) -> Vec<Range> {
        let mut v: Vec<Range> = self.range_at(func).copied().into_iter().collect();
        v.extend(targets(self.frags(), func).iter().filter_map(|&f| self.range_at(f as u32)));
        v
    }

    pub fn xrefs_to(&self, rva: u32) -> &[u64] {
        targets(self.xrefs(), rva)
    }
}

fn prune(cache: &Path) {
    let ours = |p: &Path| {
        let hash = p.file_name().and_then(|n| n.to_str()).and_then(|n| n.rsplit_once('-')?.1.split('.').next());
        p.extension().is_some_and(|e| e == "idx" || e == "tmp") && hash.is_some_and(|h| h.len() == 16 && h.bytes().all(|c| c.is_ascii_hexdigit()))
    };
    let mut files: Vec<_> = std::fs::read_dir(cache)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| ours(&e.path()))
        .filter_map(|e| Some((e.metadata().ok()?.modified().ok()?, e.path())))
        .collect();
    files.sort_unstable();
    for (_, old) in files.iter().rev().skip(KEEP) {
        let _ = std::fs::remove_file(old);
    }
}

pub fn pack(target: u32, rest: u64) -> u64 {
    (target as u64) << 33 | rest
}

pub fn target(x: u64) -> u32 {
    (x >> 33) as u32
}

pub fn targets(list: &[u64], key: u32) -> &[u64] {
    let a = list.partition_point(|&x| target(x) < key);
    let b = a + list[a..].partition_point(|&x| target(x) == key);
    &list[a..b]
}

pub fn from(x: u64) -> u32 {
    x as u32 & 0x7fff_ffff
}
pub fn kind(x: u64) -> u64 {
    x >> 31 & 3
}

fn range_at(ranges: &[Range], rva: u32) -> Option<&Range> {
    let i = ranges.partition_point(|r| r.begin <= rva);
    ranges[..i].last().filter(|r| rva < r.end)
}

pub fn decode(pe: &Pe, begin: u32, end: u32) -> impl Iterator<Item = Instruction> + '_ {
    let b = pe.at(begin);
    let b = &b[..b.len().min(end.saturating_sub(begin) as usize)];
    Decoder::with_ip(64, b, pe.base + begin as u64, DecoderOptions::NONE).into_iter()
}

pub fn refs(pe: &Pe, i: &Instruction) -> [Option<(u32, u64)>; 2] {
    let branch = match i.flow_control() {
        FlowControl::Call => Some(CALL),
        FlowControl::UnconditionalBranch | FlowControl::ConditionalBranch => Some(JUMP),
        _ => None,
    };
    let near = branch.filter(|_| i.near_branch_target() != 0).and_then(|k| Some((pe.to_rva(i.near_branch_target())?, k)));
    let data = i.is_ip_rel_memory_operand().then(|| i.ip_rel_memory_address()).and_then(|a| {
        Some((pe.to_rva(a)?, if matches!(i.code(), Code::Lea_r64_m | Code::Lea_r32_m) { ADDR } else { MEM }))
    });
    [near, data]
}

fn scan(pe: &Pe, r: &Range, out: &mut Vec<u64>) {
    for i in decode(pe, r.begin, r.end) {
        if i.is_invalid() {
            continue;
        }
        for (t, k) in refs(pe, &i).into_iter().flatten() {
            if k != JUMP || t < r.begin || t >= r.end {
                out.push(pack(t, k << 31 | (i.ip() - pe.base)));
            }
        }
    }
}

fn find_end(pe: &Pe, begin: u32, limit: u32) -> u32 {
    let (mut far, mut end) = (begin, begin);
    for i in decode(pe, begin, limit) {
        if i.is_invalid() || i.code() == Code::Int3 {
            break;
        }
        end = (i.next_ip() - pe.base) as u32;
        match i.flow_control() {
            FlowControl::ConditionalBranch | FlowControl::UnconditionalBranch => {
                if let Some(t) = pe.to_rva(i.near_branch_target()).filter(|&t| t >= begin && t < limit) {
                    if i.flow_control() == FlowControl::ConditionalBranch {
                        far = far.max(t);
                    }
                }
                if i.flow_control() == FlowControl::UnconditionalBranch && end > far {
                    break;
                }
            }
            FlowControl::Return | FlowControl::IndirectBranch | FlowControl::Exception if end > far => break,
            _ => {}
        }
    }
    end
}

fn funclets(pe: &Pe, unwind: u32) -> Vec<u32> {
    let get = || -> Option<Vec<u32>> {
        let info = pe.at(unwind);
        let (flags, codes) = (info.first()? >> 3, *info.get(2)? as u32);
        if flags & 3 == 0 || flags & 4 != 0 {
            return None;
        }
        let data = pe.u32(unwind.checked_add(4 + ((codes + 1) & !1) * 2 + 4)?)?;
        let f = |o: u32| pe.u32(data.checked_add(o)?);
        if !(0x1993_0520..=0x1993_0522).contains(&(f(0)? & 0x1fff_ffff)) {
            return None;
        }
        let mut out = Vec::new();
        let (states, map, tries, trymap) = (f(4)?, f(8)?, f(12)?, f(16)?);
        for s in 0..states.min(1 << 16) {
            out.push(pe.u32(map.checked_add(s * 8 + 4)?)?);
        }
        for t in 0..tries.min(1 << 12) {
            let e = trymap.checked_add(t * 20)?;
            let (n, handlers) = (pe.u32(e.checked_add(12)?)?, pe.u32(e.checked_add(16)?)?);
            for h in 0..n.min(256) {
                out.push(pe.u32(handlers.checked_add(h * 20 + 12)?)?);
            }
        }
        out.retain(|&x| x != 0);
        out.sort_unstable();
        out.dedup();
        Some(out)
    };
    get().unwrap_or_default()
}

fn chain_parent(pe: &Pe, begin: u32, mut unwind: u32) -> u32 {
    let mut parent = begin;
    for _ in 0..32 {
        let info = pe.at(unwind);
        let (Some(&v), Some(&codes)) = (info.first(), info.get(2)) else { break };
        if v >> 3 & 4 == 0 {
            break;
        }
        let at = unwind.saturating_add(4 + ((codes as u32 + 1) & !1) * 2);
        let (Some(b), Some(u)) = (pe.u32(at), pe.u32(at.saturating_add(8))) else { break };
        (parent, unwind) = (b, u);
    }
    parent
}

struct Built {
    ranges: Vec<Range>,
    frags: Vec<u64>,
    xrefs: Vec<u64>,
    sources: Vec<Source>,
}

fn table_ranges(pe: &Pe) -> Vec<Range> {
    let mut table = pe.runtime_functions();
    table.par_sort_unstable();
    table.dedup_by_key(|t| t.0);
    let mut owned: Vec<u64> = table
        .par_iter()
        .flat_map_iter(|&(begin, _, unwind)| {
            let f = funclets(pe, unwind);
            let f = if f.binary_search(&begin).is_ok() { vec![] } else { f };
            f.into_iter().map(move |x| pack(x, begin as u64))
        })
        .collect();
    owned.par_sort_unstable();
    owned.dedup();
    let mut ranges: Vec<Range> = table
        .par_iter()
        .map(|&(begin, end, unwind)| {
            let mut func = chain_parent(pe, begin, unwind);
            if let [one] = targets(&owned, func) {
                func = *one as u32;
            }
            Range { begin, end, func, found: 0 }
        })
        .collect();
    let starts: Vec<u32> = ranges.iter().map(|r| r.begin).collect();
    ranges.par_iter_mut().for_each(|r| {
        if starts.binary_search(&r.func).is_err() {
            r.func = r.begin;
        }
    });
    ranges
}

fn build(pe: &Pe, log: &dyn Fn(String)) -> Built {
    let t = std::time::Instant::now();
    let mut ranges = table_ranges(pe);
    log(format!("{:.2}s  {} code ranges from the exception table", t.elapsed().as_secs_f32(), ranges.len()));
    let mut xrefs: Vec<u64> = Vec::new();
    let mut fresh = ranges.clone();
    for round in 0..16 {
        let parts: Vec<Vec<u64>> = fresh
            .par_chunks(2048)
            .map(|c| {
                let mut out = Vec::new();
                c.iter().for_each(|r| scan(pe, r, &mut out));
                out
            })
            .collect();
        let new = parts.concat();
        let mut starts: Vec<u32> = new
            .par_iter()
            .filter(|&&x| kind(x) != MEM)
            .map(|&x| target(x))
            .filter(|&t| pe.is_exec(t) && range_at(&ranges, t).is_none())
            .collect();
        xrefs.extend(new);
        if round == 0 {
            starts.extend(pe.ptrs.iter().map(|&p| target(p)).chain([pe.entry]).chain(pe.go_names.keys().copied()).filter(|&t| pe.is_exec(t) && range_at(&ranges, t).is_none()));
        }
        starts.par_sort_unstable();
        starts.dedup();
        fresh = starts
            .par_iter()
            .enumerate()
            .filter_map(|(i, &begin)| {
                let next = ranges.get(ranges.partition_point(|r| r.begin <= begin)).map_or(u32::MAX, |r| r.begin);
                let limit = next.min(starts.get(i + 1).copied().unwrap_or(u32::MAX));
                let end = find_end(pe, begin, limit);
                (end > begin).then_some(Range { begin, end, func: begin, found: 1 })
            })
            .collect();
        log(format!("{:.2}s  pass {}: {} references so far, {} unlisted functions found", t.elapsed().as_secs_f32(), round + 1, xrefs.len(), fresh.len()));
        if fresh.is_empty() {
            break;
        }
        ranges.extend(&fresh);
        ranges.par_sort_unstable_by_key(|r| r.begin);
    }
    xrefs.par_sort_unstable();
    let mut frags: Vec<u64> = ranges.iter().filter(|r| r.func != r.begin).map(|r| pack(r.func, r.begin as u64)).collect();
    frags.par_sort_unstable();
    let mut sources: Vec<Source> = xrefs
        .par_iter()
        .filter(|&&x| kind(x) >= ADDR)
        .filter_map(|&x| {
            let (path, len, line) = location(pe, target(x))?;
            Some(Source { path, len, line, func: range_at(&ranges, from(x))?.func })
        })
        .collect();
    let text = |s: &Source| &pe.at(s.path)[..s.len as usize];
    sources.par_sort_unstable_by(|a, b| text(a).cmp(text(b)).then((a.func, a.line).cmp(&(b.func, b.line))));
    sources.dedup_by(|a, b| text(a) == text(b) && (a.func, a.line) == (b.func, b.line));
    log(format!("{:.2}s  sorted; {} source locations", t.elapsed().as_secs_f32(), sources.len()));
    Built { ranges, frags, xrefs, sources }
}

pub fn location(pe: &Pe, slot: u32) -> Option<(u32, u32, u32)> {
    let path = pe.pointer(slot)?;
    let len = pe.u64(slot.checked_add(8)?).filter(|l| (4..=512).contains(l))? as usize;
    let text = pe.at(path).get(..len)?;
    if !text.ends_with(b".rs") || !text.iter().all(|c| (0x20..0x7f).contains(c)) {
        return None;
    }
    let (line, col) = (pe.u32(slot.checked_add(16)?)?, pe.u32(slot.checked_add(20)?)?);
    ((1..1_000_000).contains(&line) && (1..100_000).contains(&col)).then_some((path, len as u32, line))
}
