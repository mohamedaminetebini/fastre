use crate::index::{decode, from, kind, location, refs, ADDR, CALL, JUMP, MEM};
use crate::tools::Bin;
use iced_x86::{Instruction, OpKind};
use rayon::prelude::*;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, Ordering::Relaxed};

const FORMAT: u64 = 1;
const SAMPLE: usize = 64;
const COMMON: u32 = 1000;
const AROUND: usize = 8;

fn hash(tag: u64, data: impl IntoIterator<Item = u64>) -> u64 {
    data.into_iter().fold(mix(tag ^ 0x9e37_79b9_7f4a_7c15), |h, x| mix(h ^ mix(x.wrapping_add(0x2545_f491_4f6c_dd1d))))
}
fn mix(mut x: u64) -> u64 {
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}
fn hash_bytes(tag: u64, b: &[u8]) -> u64 {
    hash(tag, b.iter().map(|&c| c as u64))
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Print {
    pub exact: u64,
    pub facts: Vec<u64>,
    pub near: Vec<u64>,
    pub runs: Vec<u64>,
    pub total: u32,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Anchor {
    pub data: bool,
    pub uses: Vec<Use>,
}
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Use {
    pub print: Print,
    pub func: u32,
    pub index: Option<u32>,
    pub around: Vec<u64>,
    pub delta: u32,
}

pub type Ranked = Vec<(f32, u32)>;

pub const SURE: f32 = 0.5;
pub const LEAD: f32 = 0.3;

fn clear(first: f32, second: f32, lead: f32) -> bool {
    first - second >= 0.02 + lead * (1.0 - first)
}

pub fn decided(r: &Ranked, home: u32) -> Option<(f32, u32)> {
    let (s, f) = *r.first()?;
    if let Some(x) = r.iter().find(|x| x.1 == home && x.0 >= 0.95 && x.0 + 1e-3 >= s) {
        return Some(*x);
    }
    (s >= SURE && r.get(1).is_none_or(|x| clear(s, x.0, LEAD))).then_some((s, f))
}

impl Bin {
    fn main_code(&self, f: u32) -> Vec<Instruction> {
        self.idx.range_at(f).map_or(vec![], |r| decode(&self.pe, r.begin, r.end).collect())
    }
    fn all_code(&self, f: u32) -> Vec<Instruction> {
        self.idx.pieces(f).iter().flat_map(|r| decode(&self.pe, r.begin, r.end)).collect()
    }

    fn content(&self, i: &Instruction) -> (u64, bool) {
        let [near, data] = refs(&self.pe, i);
        if let Some((_, k)) = near {
            return (k + 1, false);
        }
        let Some((t, k)) = data else { return (0, false) };
        if let Some(n) = self.pe.imports.get(&t) {
            return (hash_bytes(10, n.as_bytes()), true);
        }
        let Some(s) = self.pe.section(t) else { return (0, false) };
        if s.exec || s.write {
            return (if s.exec { 5 } else { 6 }, false);
        }
        if let Some((p, l, _)) = location(&self.pe, t) {
            return (hash_bytes(11, &self.pe.at(p)[..l as usize]), true);
        }
        let b = self.pe.at(t);
        if let Some(p) = self.pe.pointer(t) {
            let text = self.pe.u64(t.saturating_add(8)).filter(|l| (4..=4096).contains(l)).and_then(|l| self.pe.at(p).get(..l as usize));
            return match text.filter(|b| b.iter().all(|c| (0x20..0x7f).contains(c))) {
                Some(b) => (hash_bytes(12, b), true),
                None => (7, false),
            };
        }
        if k == MEM {
            let n = i.memory_size().size().clamp(1, 32);
            return b.get(..n).map_or((8, false), |b| (hash_bytes(13, b), n >= 8 && b.iter().any(|&c| c != 0 && c != 0xff)));
        }
        match b.get(..8) {
            Some(b) if b.iter().all(|c| (0x20..0x7f).contains(c)) => (hash_bytes(14, b), true),
            _ => (9, false),
        }
    }

    fn strict(&self, i: &Instruction) -> u64 {
        let local = i.near_branch_target() != 0;
        let place = i.is_ip_rel_memory_operand() || local;
        let regs = [i.op0_register(), i.op1_register(), i.op2_register(), i.memory_base(), i.memory_index()].iter().fold(0u64, |a, &r| a << 8 | r as u64 & 0xff);
        let imm = (0..i.op_count()).filter(|&n| !local && matches!(i.op_kind(n), OpKind::Immediate8 | OpKind::Immediate16 | OpKind::Immediate32 | OpKind::Immediate64 | OpKind::Immediate8to16 | OpKind::Immediate8to32 | OpKind::Immediate8to64 | OpKind::Immediate32to64)).fold(0, |a, n| mix(a) ^ i.immediate(n));
        hash(20, [i.code() as u64, regs, imm, if place { 0 } else { i.memory_displacement64() }, i.memory_index_scale() as u64, self.content(i).0])
    }

    #[cfg(test)]
    fn exact(&self, f: u32) -> u64 {
        self.ids(f)[0]
    }

    fn ids(&self, f: u32) -> [u64; 3] {
        let Some(r) = self.idx.range_at(f) else { return [0; 3] };
        let (mut exact, mut fact, mut run, mut last) = (21, u64::MAX, u64::MAX, [0u64; 4]);
        for (n, i) in decode(&self.pe, r.begin, r.end).enumerate() {
            exact = hash(exact, [self.strict(&i)]);
            if let (c, true) = self.content(&i) {
                fact = fact.min(mix(c));
            }
            last = [last[1], last[2], last[3], i.code() as u64];
            if n >= 3 {
                run = run.min(hash(19, last));
            }
        }
        [exact, fact, run]
    }

    fn whole_text(&self, code: &[Instruction], n: usize) -> Option<u64> {
        let (t, _) = refs(&self.pe, &code[n])[1].filter(|r| r.1 == ADDR)?;
        let len = (n + 1..n + 5).chain(n.saturating_sub(2)..n).filter_map(|k| code.get(k)).find(|i| {
            i.mnemonic() == iced_x86::Mnemonic::Mov && i.op0_kind() == OpKind::Register && matches!(i.op1_kind(), OpKind::Immediate32 | OpKind::Immediate32to64) && (3..=4096).contains(&i.immediate(1))
        })?;
        let s = self.pe.section(t).filter(|s| !s.exec && !s.write).and_then(|_| self.pe.at(t).get(..len.immediate(1) as usize))?;
        s.iter().all(|&c| (0x20..0x7f).contains(&c) || c == b'\n').then(|| hash_bytes(22, s))
    }

    fn print(&self, f: u32, ids: &dyn Fn(u32) -> [u64; 3]) -> Print {
        let code = self.main_code(f);
        let beside = |tag: u64, g: u32| {
            let id = ids(g);
            (0..3).filter(move |&k| id[k] != u64::MAX).map(move |k| hash(tag + k as u64, [id[k]]))
        };
        let (mut facts, mut near) = (vec![], vec![]);
        for (n, i) in code.iter().enumerate() {
            facts.extend(self.whole_text(&code, n));
            if let (c, true) = self.content(i) {
                let number = refs(&self.pe, i)[1].is_some_and(|(t, k)| k == MEM && !self.pe.imports.contains_key(&t));
                if number { near.push(c) } else { facts.push(c) }
            }
            if let Some((_, _, line)) = refs(&self.pe, i)[1].and_then(|(t, _)| location(&self.pe, t)) {
                near.push(hash(15, [self.content(i).0, line as u64]));
            }
            for n in 0..i.op_count() {
                let big = matches!(i.op_kind(n), OpKind::Immediate32 | OpKind::Immediate64 | OpKind::Immediate32to64);
                let v = if big { i.immediate(n) } else { 0 };
                if v > 0xffff && (v as i64) < -0xffff || v > 0xffff && v.count_ones() > 2 && (v as i64) > 0 {
                    near.push(hash(16, [v]));
                }
            }
            for (t, k) in refs(&self.pe, i).into_iter().flatten() {
                if (k == CALL || k == JUMP) && self.func_of(t).is_some_and(|g| g != f && g == t) {
                    near.extend(beside(30, t));
                }
            }
        }
        let callers = self.idx.xrefs_to(f);
        if callers.len() <= 32 {
            near.extend(callers.iter().filter(|&&x| kind(x) != MEM).filter_map(|&x| self.func_of(from(x))).filter(|&g| g != f).flat_map(|g| beside(40, g)));
        }
        let r = self.idx.ranges();
        let at = r.partition_point(|r| r.begin < f);
        let own = |x: &&crate::index::Range| x.func == x.begin && x.begin != f;
        near.extend(r[..at].iter().rev().take(40).filter(own).take(3).flat_map(|x| beside(50, x.begin)));
        near.extend(r[at..].iter().take(40).filter(own).take(3).flat_map(|x| beside(60, x.begin)));
        let mut runs: Vec<u64> = code.windows(4).map(|w| hash(19, w.iter().map(|i| i.code() as u64))).collect();
        for v in [&mut facts, &mut near, &mut runs] {
            v.sort_unstable();
            v.dedup();
        }
        let total = runs.len() as u32;
        Print { exact: ids(f)[0], facts, near, runs, total }
    }

    fn saved_print(&self, f: u32) -> Print {
        let mut p = self.print(f, &|g| self.ids(g));
        p.runs.truncate(SAMPLE);
        p.facts.truncate(96);
        p.near.truncate(160);
        p
    }

    pub fn find_similar(&self, prints: &[(&Print, u32)]) -> Vec<Ranked> {
        let funcs: Vec<u32> = self.idx.ranges().iter().filter(|r| r.func == r.begin).map(|r| r.begin).collect();
        let known: Vec<[u64; 3]> = funcs.par_iter().map(|&f| self.ids(f)).collect();
        let id_of = |f: u32| funcs.binary_search(&f).map_or([0; 3], |i| known[i]);

        let mut ids: HashMap<u64, u32> = HashMap::new();
        let mut asked: Vec<Vec<u32>> = vec![];
        for (n, (p, _)) in prints.iter().enumerate() {
            for &x in p.facts.iter().chain(&p.near).chain(&p.runs).chain([&p.exact]) {
                let id = *ids.entry(x).or_insert_with(|| {
                    asked.push(vec![]);
                    asked.len() as u32 - 1
                });
                asked[id as usize].push(n as u32);
            }
        }
        let counts: Vec<AtomicU32> = asked.iter().map(|_| AtomicU32::new(0)).collect();
        let hits: Vec<(u32, u32)> = funcs
            .par_iter()
            .flat_map_iter(|&f| {
                let p = self.print(f, &id_of);
                let found: Vec<(u32, u32)> = [&p.facts, &p.near, &p.runs, &vec![p.exact]]
                    .into_iter()
                    .flatten()
                    .filter_map(|x| ids.get(x))
                    .filter(|&&id| counts[id as usize].fetch_add(1, Relaxed) < COMMON)
                    .map(|&id| (id, f))
                    .collect();
                found
            })
            .collect();
        let weight = |id: u32| (funcs.len() as f32 / counts[id as usize].load(Relaxed).max(1) as f32).ln().max(0.1);
        let mut rough: Vec<HashMap<u32, f32>> = vec![HashMap::new(); prints.len()];
        for (id, f) in hits {
            if counts[id as usize].load(Relaxed) <= COMMON {
                for &n in &asked[id as usize] {
                    *rough[n as usize].entry(f).or_default() += weight(id);
                }
            }
        }
        prints
            .par_iter()
            .zip(rough)
            .map(|((old, home), rough)| {
                let mut top: Vec<(f32, u32)> = rough.into_iter().map(|(f, s)| (s, f)).collect();
                top.sort_unstable_by(|a, b| b.0.total_cmp(&a.0).then(a.1.cmp(&b.1)));
                top.truncate(24);
                if funcs.binary_search(home).is_ok() && !top.iter().any(|t| t.1 == *home) {
                    top.push((0.0, *home));
                }
                let mut out: Ranked = top.iter().map(|&(_, f)| (similarity(old, &self.print(f, &id_of), &|x| weight(ids[&x])), f)).collect();
                out.sort_unstable_by(|a, b| b.0.total_cmp(&a.0).then(a.1.cmp(&b.1)));
                out.truncate(5);
                out
            })
            .collect()
    }
}

#[derive(Debug, Default)]
pub struct Found {
    pub place: Option<(f32, u32)>,
    pub maybe: Ranked,
}

impl Bin {
    pub fn anchor(&self, rva: u32) -> Anchor {
        let index_of = |code: &[Instruction], at: u32| code.iter().position(|i| i.ip() == self.pe.base + at as u64);
        if let Some(f) = self.func_of(rva) {
            let mut u = Use { print: self.saved_print(f), func: f, ..Use::default() };
            if rva != f {
                let code = self.all_code(f);
                let Some(n) = index_of(&code, rva) else { return Anchor::default() };
                (u.index, u.around) = (Some(n as u32), self.around(&code, n));
            }
            return Anchor { data: false, uses: vec![u] };
        }
        let mut a = Anchor { data: true, uses: vec![] };
        let Some(item) = self.start_before(rva).filter(|&i| rva - i < 4096) else { return a };
        let mut seen: Vec<(u32, u32, u32)> = vec![];
        for &x in self.idx.xrefs_to(item).iter().take(64) {
            if let Some(r) = self.idx.range_at(from(x)).filter(|r| !seen.iter().any(|s| s.1 == r.func)) {
                let size = self.idx.range_at(r.func).map_or(0, |m| m.end - m.begin);
                seen.push((size.abs_diff(600), r.func, from(x)));
            }
        }
        seen.sort_unstable();
        for (_, f, at) in seen.into_iter().take(3) {
            let code = self.all_code(f);
            if let Some(n) = index_of(&code, at) {
                a.uses.push(Use { print: self.saved_print(f), func: f, index: Some(n as u32), around: self.around(&code, n), delta: rva - item });
            }
        }
        a
    }

    fn token(&self, i: &Instruction) -> u64 {
        hash(23, [i.code() as u64, self.content(i).0])
    }
    fn around(&self, code: &[Instruction], n: usize) -> Vec<u64> {
        (0..=2 * AROUND).map(|k| (n + k).checked_sub(AROUND).and_then(|p| code.get(p)).map_or(0, |i| self.token(i))).collect()
    }

    fn place_in(&self, f: u32, u: &Use) -> Option<Instruction> {
        let (code, n) = (self.all_code(f), u.index? as usize);
        if self.ids(f)[0] == u.print.exact {
            if let Some(i) = code.get(n).filter(|i| self.token(i) == u.around[AROUND]) {
                return Some(*i);
            }
        }
        let tokens: Vec<u64> = code.iter().map(|i| self.token(i)).collect();
        let score = |p: usize| (0..=2 * AROUND).filter(|&k| (p + k).checked_sub(AROUND).and_then(|q| tokens.get(q)).copied().unwrap_or(0) == u.around[k]).count();
        let mut best: Vec<(usize, usize)> = (0..code.len()).filter(|&p| tokens[p] == u.around[AROUND]).map(|p| (score(p), p)).collect();
        best.sort_unstable_by(|a, b| b.cmp(a));
        let (s, p) = *best.first()?;
        (s > AROUND + 2 && best.get(1).is_none_or(|x| x.0 + 2 <= s)).then(|| code[p])
    }

    pub fn locate(&self, anchors: &[&Anchor]) -> Vec<Found> {
        let uses: Vec<&Use> = anchors.iter().flat_map(|a| &a.uses).collect();
        let ranked = self.find_similar(&uses.iter().map(|u| (&u.print, u.func)).collect::<Vec<_>>());
        let mut ranked = uses.into_iter().zip(ranked);
        anchors
            .iter()
            .map(|a| {
                let mut out = Found::default();
                let mut votes: Vec<(f32, u32)> = vec![];
                for (u, r) in ranked.by_ref().take(a.uses.len()) {
                    if let Some((s, f)) = decided(&r, u.func) {
                        let at = match u.index {
                            None => Some(f),
                            Some(_) => self.place_in(f, u).and_then(|i| if a.data { refs(&self.pe, &i)[1].and_then(|t| t.0.checked_add(u.delta)) } else { Some((i.ip() - self.pe.base) as u32) }),
                        };
                        votes.extend(at.map(|at| (s, at)));
                    }
                    if out.maybe.is_empty() {
                        out.maybe = r;
                    }
                }
                votes.sort_unstable_by(|a, b| b.0.total_cmp(&a.0));
                if votes.iter().all(|v| v.1 == votes[0].1) {
                    out.place = votes.first().copied().filter(|v| !a.data || self.pe.section(v.1).is_some_and(|s| !s.exec));
                }
                out
            })
            .collect()
    }
}

fn hex(v: &[u64]) -> String {
    v.iter().map(|x| format!("{x:x}")).collect::<Vec<_>>().join(" ")
}
fn unhex(v: &Value) -> Option<Vec<u64>> {
    v.as_str()?.split_whitespace().map(|x| u64::from_str_radix(x, 16).ok()).collect()
}

impl Anchor {
    pub fn to_json(&self) -> Value {
        let uses: Vec<Value> = self
            .uses
            .iter()
            .map(|u| {
                let p = &u.print;
                json!({"func": u.func, "index": u.index, "around": hex(&u.around), "delta": u.delta, "exact": hex(&[p.exact]),
                       "facts": hex(&p.facts), "near": hex(&p.near), "runs": hex(&p.runs), "total": p.total})
            })
            .collect();
        json!({"format": FORMAT, "data": self.data, "uses": uses})
    }

    pub fn from_json(v: &Value) -> Option<Anchor> {
        let int = |v: &Value| v.as_u64().and_then(|x| u32::try_from(x).ok());
        if v["format"].as_u64() != Some(FORMAT) {
            return None;
        }
        let read = |u: &Value| -> Option<Use> {
            let lists = [unhex(&u["facts"])?, unhex(&u["near"])?, unhex(&u["runs"])?];
            if lists.iter().any(|l| !l.is_sorted()) {
                return None;
            }
            let [facts, near, runs] = lists;
            let u = Use {
                print: Print { exact: *unhex(&u["exact"])?.first()?, facts, near, runs, total: int(&u["total"])? },
                func: int(&u["func"])?,
                index: int(&u["index"]),
                around: unhex(&u["around"])?,
                delta: int(&u["delta"])?,
            };
            (u.index.is_none() || u.around.len() == 2 * AROUND + 1).then_some(u)
        };
        Some(Anchor { data: v["data"].as_bool()?, uses: v["uses"].as_array()?.iter().map(read).collect::<Option<_>>()? })
    }
}

fn similarity(old: &Print, new: &Print, weight: &dyn Fn(u64) -> f32) -> f32 {
    let (mut have, mut all) = (0.0, 0.0);
    for (a, b, w, missing) in [(&old.facts, &new.facts, 2.0, 1.0), (&old.near, &new.near, 1.0, 0.2), (&old.runs, &new.runs, 1.0, 1.0)] {
        for &x in a.iter() {
            let hit = b.binary_search(&x).is_ok();
            let v = w * weight(x);
            have += if hit { v } else { 0.0 };
            all += if hit { v } else { v * missing };
        }
    }
    let same = old.exact == new.exact;
    if same {
        have += 10.0;
        all += 10.0;
    }
    if all == 0.0 {
        return 0.0;
    }
    let (a, b) = (old.total.max(4) as f32, new.total.max(4) as f32);
    have / all * (a.min(b) / a.max(b)).sqrt()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    #[ignore]
    fn grade() {
        let open = |v: &str| crate::tools::tests::open(Path::new(&std::env::var(v).unwrap()), &crate::tools::cache_dir()).unwrap();
        let (old, new) = (open("FASTRE_OLD"), open("FASTRE_NEW"));
        let strip = regex::Regex::new(r"17h[0-9a-f]{16}E|Cs[0-9A-Za-z]+_").unwrap();
        let names = |b: &Bin| -> HashMap<String, Vec<u32>> {
            let mut m: HashMap<String, Vec<u32>> = HashMap::new();
            for (r, n) in b.pe.export_names() {
                if b.func_of(r) == Some(r) {
                    let v = m.entry(strip.replace_all(&n, "").into_owned()).or_default();
                    if !v.contains(&r) {
                        v.push(r);
                    }
                }
            }
            m
        };
        let (a, b) = (names(&old), names(&new));
        let mut truth: Vec<(u32, u32, &String)> = a.iter().filter(|x| x.1.len() == 1).filter_map(|(n, r)| Some((r[0], *b.get(n).filter(|v| v.len() == 1)?.first()?, n))).collect();
        truth.sort_by_key(|t| mix(t.0 as u64));
        truth.dedup_by_key(|t| t.0);
        let number = regex::Regex::new(r"s[0-9A-Za-z]*_").unwrap();
        let loose: std::collections::HashSet<String> = b.keys().map(|n| number.replace_all(n, "").into_owned()).collect();
        let gone: Vec<u32> = { let mut g: Vec<u32> = a.iter().filter(|(n, _)| !loose.contains(&number.replace_all(n, "").into_owned())).flat_map(|(_, r)| r.clone()).collect(); g.sort_by_key(|&t| mix(t as u64)); g.truncate(1000); g };
        println!("{} shared names", truth.len());
        truth.truncate(3000);
        let t = std::time::Instant::now();
        let prints: Vec<Print> = truth.par_iter().map(|t| old.saved_print(t.0)).chain(gone.par_iter().map(|&g| old.saved_print(g))).collect();
        println!("described in {:.2}s", t.elapsed().as_secs_f32());
        let t = std::time::Instant::now();
        let found = new.find_similar(&prints.iter().zip(truth.iter().map(|t| t.0).chain(gone.iter().copied())).collect::<Vec<_>>());
        println!("searched in {:.2}s", t.elapsed().as_secs_f32());
        let text = |b: &Bin, r: u32| b.pe.at(r).get(..12).filter(|t| t.iter().all(|c| (0x20..0x7f).contains(c))).map(|t| t.to_vec());
        let mut items: Vec<u32> = truth.iter().flat_map(|t| old.main_code(t.0)).filter_map(|i| refs(&old.pe, &i)[1]).filter(|r| r.1 == ADDR && !old.pe.is_exec(r.0) && text(&old, r.0).is_some()).map(|r| r.0).collect();
        items.sort_unstable_by_key(|&i| mix(i as u64));
        items.dedup();
        items.truncate(500);
        let anchors: Vec<Anchor> = items.par_iter().map(|&i| old.anchor(i)).collect();
        let placed = new.locate(&anchors.iter().collect::<Vec<_>>());
        let good = items.iter().zip(&placed).filter(|(i, p)| p.place.is_some_and(|p| text(&new, p.1) == text(&old, **i))).count();
        println!("texts: {} asked, {good} right, {} elsewhere", items.len(), placed.iter().filter(|p| p.place.is_some()).count() - good);
        let n = truth.len();
        let home = |i: usize| if i < n { truth[i].0 } else { gone[i - n] };
        let same = truth.iter().zip(&prints).filter(|(t, p)| new.exact(t.1) == p.exact).count();
        println!("{n} graded, {same} have identical code, first place right {}", (0..n).filter(|&i| found[i].first().is_some_and(|x| x.1 == truth[i].1)).count());
        for (sure, lead) in [(0.4, 0.3), (0.5, 0.15), (0.5, 0.2), (0.5, 0.25), (0.5, 0.3), (0.5, 0.4), (0.6, 0.2), (0.6, 0.25), (0.6, 0.3), (0.7, 0.3)] {
            let take = |r: &Ranked| r.first().filter(|x| x.0 >= sure && r.get(1).is_none_or(|y| clear(x.0, y.0, lead))).map(|x| x.1);
            let (mut good, mut bad) = (0, 0);
            for i in 0..n {
                match take(&found[i]) {
                    Some(f) if f == truth[i].1 => good += 1,
                    Some(_) => bad += 1,
                    None => {}
                }
            }
            let ghosts = found[n..].iter().filter(|r| take(r).is_some()).count();
            println!("sure {sure} lead {lead}: right {:.1}%  wrong {:.2}%  | removed functions matched to something {}/{}", good as f32 * 100.0 / n as f32, bad as f32 * 100.0 / n as f32, ghosts, gone.len());
        }
        for (lo, hi) in [(0, 8), (8, 30), (30, 100), (100, u32::MAX)] {
            let g: Vec<usize> = (0..n).filter(|&i| (lo..hi).contains(&prints[i].total)).collect();
            let c = |ok: bool| g.iter().filter(|&&i| decided(&found[i], home(i)).is_some_and(|x| (x.1 == truth[i].1) == ok)).count() as f32 * 100.0 / g.len().max(1) as f32;
            let r: Vec<usize> = (n..prints.len()).filter(|&i| (lo..hi).contains(&prints[i].total)).collect();
            println!("  size {lo}..{hi}: {} functions, right {:.1}%, wrong {:.2}%, removed but matched {}/{}", g.len(), c(true), c(false), r.iter().filter(|&&i| decided(&found[i], home(i)).is_some()).count(), r.len());
        }
        let mut shown = 0;
        for i in 0..n {
            if let Some((s, f)) = decided(&found[i], home(i)).filter(|x| x.1 != truth[i].1) {
                let name = b.iter().find(|x| x.1.contains(&f)).map(|x| x.0.as_str()).unwrap_or("?");
                println!("  WRONG {s:.2} len {} identical {} {}\n     -> {}", prints[i].total, new.exact(f) == prints[i].exact, &truth[i].2[..truth[i].2.len().min(150)], &name[..name.len().min(150)]);
                shown += 1;
                if shown == 12 { break }
            }
        }
    }
}
