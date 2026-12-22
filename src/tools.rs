use crate::classes::{Classes, Table};
use crate::index::{self, decode, from, kind, location, refs, Index, Range, ADDR, CALL, JUMP, MEM};
use crate::notes::{self, Notes};
use crate::pe::Pe;
use iced_x86::{Formatter, Instruction, IntelFormatter, OpKind};
use rayon::prelude::*;
use regex::bytes::RegexBuilder;
use serde_json::{json, Value};
use std::sync::Mutex;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

type Res = Result<String, String>;

pub struct Bin {
    pub(crate) pe: Pe,
    pub(crate) idx: Index,
    pub(crate) classes: Classes,
    notes: Notes,
    path: PathBuf,
    code: Mutex<(String, String)>,
    failed: Mutex<BTreeSet<u32>>,
    stamp: (u64, Option<SystemTime>),
}

#[derive(Default)]
pub struct App {
    bins: HashMap<PathBuf, Bin>,
    last: Option<PathBuf>,
}

pub fn cache_dir() -> PathBuf {
    let home = std::env::var_os("FASTRE_CACHE").map(PathBuf::from);
    home.unwrap_or_else(|| PathBuf::from(std::env::var_os("USERPROFILE").unwrap_or_default()).join(".cache").join("fastre"))
}

fn stamp(p: &Path) -> Result<(u64, Option<SystemTime>), String> {
    let m = std::fs::metadata(p).map_err(|e| format!("cannot read {}: {e}", p.display()))?;
    Ok((m.len(), m.modified().ok()))
}

fn cut(s: &str, n: usize) -> String {
    let mut out: String = s.chars().take(n).flat_map(|c| c.escape_debug()).collect();
    if s.chars().nth(n).is_some() {
        out.push_str("...");
    }
    out
}

fn file_name(p: &Path) -> String {
    p.file_name().unwrap_or_default().to_string_lossy().into_owned()
}

fn text_arg<'a>(a: &'a Value, k: &str) -> Result<&'a str, String> {
    a[k].as_str().filter(|s| !s.is_empty()).ok_or(format!("missing argument: {k}"))
}
fn num(a: &Value, k: &str, default: usize, max: usize) -> usize {
    a[k].as_u64().map_or(default, |v| v as usize).min(max)
}

const HUGE: usize = 100_000;
const PART: u32 = 8192;

fn leaves(i: &Instruction) -> bool {
    use iced_x86::FlowControl::*;
    matches!(i.flow_control(), UnconditionalBranch | IndirectBranch | Return | Exception | Interrupt)
}

fn ident(n: &str) -> String {
    n.rsplit('!').next().unwrap_or(n).replace(|c: char| !c.is_ascii_alphanumeric() && !"_:.$".contains(c), "_")
}

fn section(o: &mut String, title: &str, items: &[String], max: usize) {
    if items.is_empty() {
        return;
    }
    let _ = writeln!(o, "{title} ({}):", items.len());
    for i in items.iter().take(max) {
        let _ = writeln!(o, "  {i}");
    }
    if items.len() > max {
        let _ = writeln!(o, "  ... {} more", items.len() - max);
    }
}

fn page<T>(out: &mut String, a: &Value, items: &[T], mut line: impl FnMut(&mut String, &T)) {
    let (offset, limit) = (num(a, "offset", 0, usize::MAX), num(a, "limit", 30, 300).max(1));
    for i in items.iter().skip(offset).take(limit) {
        line(out, i);
    }
    let end = offset.saturating_add(limit);
    if end < items.len() {
        let _ = writeln!(out, "... {} more; pass offset={end}", items.len() - end);
    }
}

const PAGING: [(&str, &str, &str); 2] = [("limit", "integer", "Results per page (default 30, max 300)"), ("offset", "integer", "Results to skip")];
const ADDRESS: (&str, &str, &str) = ("address", "string", "Hex address such as 0x140001000, a function name from search_names or annotate, or an import such as CreateFileW");

pub fn list() -> Value {
    let tool = |name: &str, about: &str, need: &[(&str, &str, &str)], opt: &[(&str, &str, &str)]| {
        let mut props = serde_json::Map::new();
        for (n, t, d) in need.iter().chain(opt) {
            props.insert(n.to_string(), json!({"type": t, "description": d}));
        }
        if name != "open_binary" {
            props.insert("path".into(), json!({"type": "string", "description": "Program to use; defaults to the last one opened"}));
        }
        let required: Vec<&str> = need.iter().map(|n| n.0).collect();
        json!({"name": name, "description": about, "annotations": {"readOnlyHint": !["annotate", "carry_notes"].contains(&name)},
               "inputSchema": {"type": "object", "properties": props, "required": required}})
    };
    let [limit, offset] = PAGING;
    json!([
        tool("open_binary", "Open a 64-bit Windows program (exe or dll) and index it. Fast even for files of hundreds of MB; the index is saved. Call this first.",
            &[("path", "string", "Full path of the program")], &[]),
        tool("search_strings", "Find text in the program's data (UTF-8 and UTF-16) and the functions that use it. The best way to locate a feature. Neighbouring strings may appear joined, because Rust stores them without separators.",
            &[("query", "string", "Text to find")],
            &[("regex", "boolean", "Treat query as a regular expression (UTF-8 only)"), ("case_sensitive", "boolean", "Default false"), limit, offset]),
        tool("search_sources", "Rust programs only: find source files by path, taken from panic locations. If exactly one file matches, lists its functions.",
            &[("query", "string", "Part of a source path, such as voice or http/src/client.rs")], &[limit, offset]),
        tool("search_names", "Find functions by name: names saved with annotate, exports, names built into Go programs, and C++ classes. AudioPlayer::virtual_3 is virtual function 3 of that class (counting from 0), and AudioPlayer::vftable its table of virtual functions.",
            &[("query", "string", "Part of a name, such as login or http.(*Client).Do")], &[limit, offset]),
        tool("search_imports", "List imported Windows API functions matching a name, with how often each is used.",
            &[("query", "string", "Part of a dll or function name")], &[limit, offset]),
        tool("function_info", "Summarise the function at an address: size, source files, callers, callees, imports and strings. For a C++ virtual function, also its versions in related classes; for a class table (::vftable), its base classes and functions.", &[ADDRESS], &[]),
        tool("xrefs", "List the code and data that refer to an address, string, function or import.", &[ADDRESS], &[limit, offset]),
        tool("decompile", "Show a function as C-like code, with known names, strings and notes. Types and variable names are guesses; check important details with disassemble. Code it believes can never run is left out. Usually well under a second; up to a minute for large functions. Functions too large to decompile whole are shown in parts: the part containing the address.",
            &[ADDRESS], &[("limit", "integer", "Lines to show (default 400, max 3000)"), ("offset", "integer", "Lines to skip")]),
        tool("annotate", "Save a name or note for an address. Names appear in all results and work as addresses. Kept between sessions, for this exact version of the program.",
            &[ADDRESS], &[("name", "string", "New name, such as pick_gateway_url or http::Client::send; empty removes it"), ("note", "string", "What you found out; replaces the old note; empty removes it")]),
        tool("list_notes", "List saved names and notes.", &[], &[("query", "string", "Only those containing this text"), limit, offset]),
        tool("carry_notes", "After a program was updated or patched: bring names and notes saved for its other version over to this one. Saves the certain matches, lists the unsure ones, and never replaces notes that are already here.",
            &[], &[("from", "string", "Path of the other program version, or its notes file. Default: the most recently changed notes for a program with this file name")]),
        tool("disassemble", "Show a function's assembly with names, strings and source lines. An address inside a function shows the whole function.",
            &[ADDRESS], &[("limit", "integer", "Instructions to show (default 200, max 2000)"), ("offset", "integer", "Instructions to skip"),
                          ("cleanup", "boolean", "Also show exception cleanup parts")]),
        tool("read_memory", "Hex and text dump of the program's data as stored in the file.", &[ADDRESS], &[("length", "integer", "Bytes (default 128, max 4096)")]),
    ])
}

impl App {
    pub fn release(&mut self) {
        self.bins.clear();
    }

    pub fn call(&mut self, name: &str, a: &Value) -> Res {
        let path = match a["path"].as_str() {
            Some(p) => std::fs::canonicalize(p).map_err(|e| format!("cannot open {p}: {e}"))?,
            None => self.last.clone().ok_or("no program is open; call open_binary first")?,
        };
        let now = stamp(&path)?;
        if self.bins.get(&path).is_some_and(|b| b.stamp != now) {
            self.bins.remove(&path);
        }
        let mut note = "";
        if !self.bins.contains_key(&path) {
            let pe = Pe::open(&path)?;
            let stem = path.file_stem().unwrap_or_default().to_string_lossy();
            let (idx, built) = Index::open(&pe, &cache_dir(), &stem, &|s| eprintln!("{s}"))?;
            note = if built { "Indexed now and saved.\n" } else { "Loaded the saved index.\n" };
            let notes = Notes::open(&notes::dir(), &path, idx.hash(), pe.base)?;
            self.bins.insert(path.clone(), Bin { classes: Classes::load(&pe, &idx), pe, idx, notes, path: path.clone(), code: Default::default(), failed: Default::default(), stamp: now });
        }
        self.last = Some(path.clone());
        let b = self.bins.get_mut(&path).unwrap();
        b.notes.refresh()?;
        b.add_anchors();
        match name {
            "open_binary" => Ok(format!("{note}{}{}", b.summary(), b.other_notes())),
            "carry_notes" => b.carry_notes(a),
            "search_strings" => b.search_strings(a),
            "search_sources" => b.search_sources(a),
            "search_names" => b.search_names(a),
            "search_imports" => b.search_imports(a),
            "function_info" => b.function_info(b.address(a)?),
            "xrefs" => b.xrefs(a),
            "disassemble" => b.disassemble(a),
            "decompile" => b.decompile(a),
            "annotate" => b.annotate(a),
            "list_notes" => b.list_notes(a),
            "read_memory" => b.read_memory(a),
            _ => Err(format!("unknown tool: {name}")),
        }
    }
}

struct Text {
    rva: u32,
    text: String,
}

fn is_text(c: u8) -> bool {
    (0x20..0x7f).contains(&c) || c >= 0x80 || matches!(c, b'\t' | b'\n' | b'\r')
}

impl Bin {
    fn va(&self, rva: u32) -> String {
        format!("0x{:x}", self.pe.base + rva as u64)
    }

    fn address(&self, a: &Value) -> Result<u32, String> {
        let s = text_arg(a, "address")?.trim();
        if let Some((&r, _)) = self.notes.items.iter().find(|(_, n)| n.name == s) {
            return Ok(r);
        }
        if let Ok(v) = u64::from_str_radix(s.trim_start_matches("0x").trim_start_matches("0X"), 16) {
            let rva = if v < self.pe.base { u32::try_from(v).ok() } else { self.pe.to_rva(v) };
            return rva.filter(|&r| self.pe.section(r).is_some()).ok_or(format!("{s} is outside the program"));
        }
        let named = |m: &HashMap<u32, String>| {
            let same = |n: &str| n.eq_ignore_ascii_case(s) || n.rsplit('!').next().is_some_and(|x| x.eq_ignore_ascii_case(s)) || ident(n) == s;
            m.iter().filter(|(_, n)| same(n)).map(|(&r, n)| (n != s, r)).min().map(|m| m.1)
        };
        named(&self.pe.exports).or_else(|| named(&self.pe.go_names)).or_else(|| named(&self.classes.names)).or_else(|| named(&self.pe.imports)).ok_or(format!("no address, saved name, function or import called {s}; try search_names"))
    }

    pub(crate) fn func_of(&self, rva: u32) -> Option<u32> {
        self.idx.range_at(rva).map(|r| r.func)
    }

    fn saved_name(&self, rva: u32) -> Option<String> {
        self.notes.items.get(&rva).map(|n| n.name.clone()).filter(|n| !n.is_empty())
    }

    fn name(&self, rva: u32) -> Option<String> {
        if let Some(n) = self.saved_name(rva) {
            return Some(n);
        }
        if let Some(n) = self.pe.exports.get(&rva).or_else(|| self.pe.go_names.get(&rva)).or_else(|| self.classes.names.get(&rva)).or_else(|| self.pe.imports.get(&rva)) {
            return Some(n.clone());
        }
        if rva == self.pe.entry {
            return Some("entry point".into());
        }
        let i = decode(&self.pe, rva, rva + 16).next().filter(|_| self.pe.is_exec(rva))?;
        let t = i.is_jmp_near_indirect().then(|| refs(&self.pe, &i)[1])??;
        self.pe.imports.get(&t.0).cloned()
    }

    fn label(&self, rva: u32) -> String {
        self.name(rva).map_or(self.va(rva), |n| format!("{} {n}", self.va(rva)))
    }

    fn continues(&self, prev: u32, next: u32) -> bool {
        let reads = self.idx.xrefs_to(next);
        next - prev <= 32
            && !reads.is_empty()
            && reads.iter().all(|&x| kind(x) == MEM)
            && index::targets(&self.pe.ptrs, next).is_empty()
            && self.pe.at(prev).get(..(next - prev) as usize).is_some_and(|b| b.iter().all(|&c| is_text(c)))
            && self.idx.xrefs_to(prev).iter().any(|&p| reads.iter().any(|&n| self.func_of(from(p)) == self.func_of(from(n))))
    }

    pub(crate) fn start_before(&self, rva: u32) -> Option<u32> {
        let last = |l: &[u64], end: u32| l[..l.partition_point(|&x| index::target(x) <= end)].last().map(|&x| index::target(x));
        let before = |end: u32| last(self.idx.xrefs(), end).max(last(&self.pe.ptrs, end));
        let mut at = before(rva)?;
        while let Some(prev) = at.checked_sub(1).and_then(before).filter(|&p| self.continues(p, at)) {
            at = prev;
        }
        Some(at)
    }
    fn start_after(&self, rva: u32) -> u32 {
        let next = |l: &[u64], at: u32| l.get(l.partition_point(|&x| index::target(x) <= at)).map_or(u32::MAX, |&x| index::target(x));
        let mut at = rva;
        loop {
            let n = next(self.idx.xrefs(), at).min(next(&self.pe.ptrs, at));
            if n == u32::MAX || !self.continues(at, n) {
                return n;
            }
            at = n;
        }
    }

    fn text_at(&self, rva: u32, len: Option<usize>) -> Option<Text> {
        if self.pe.is_exec(rva) {
            return None;
        }
        let b = self.pe.at(rva);
        let text = match len {
            Some(n) => std::str::from_utf8(b.get(..n)?).ok().filter(|t| t.bytes().all(is_text))?.to_string(),
            None => {
                let wide: Vec<u16> = b.chunks_exact(2).take(2048).map(|c| u16::from_le_bytes([c[0], c[1]])).take_while(|&c| c < 0x3000 && c != 0 && is_text(c.min(0x80) as u8)).collect();
                if wide.len() >= 3 && wide.iter().filter(|&&c| c < 0x80).count() * 2 > wide.len() {
                    String::from_utf16_lossy(&wide)
                } else {
                    let max = b.len().min(4096).min((self.start_after(rva) - rva) as usize);
                    let n = b[..max].iter().position(|&c| !is_text(c)).unwrap_or(max);
                    let t = &b[..n];
                    let ok = std::str::from_utf8(t).map_or_else(|e| e.valid_up_to(), |s| s.len());
                    std::str::from_utf8(&t[..ok]).unwrap().to_string()
                }
            }
        };
        (text.chars().count() >= 3).then_some(Text { rva, text })
    }

    fn template_at(&self, rva: u32) -> Option<(usize, Text)> {
        let b = if self.pe.is_exec(rva) { return None } else { self.pe.at(rva) };
        let (mut i, mut text, mut holes) = (0, String::new(), 0);
        while i < 4096 {
            let n = *b.get(i)? as usize;
            i += 1;
            let len = match n {
                0 => return (holes > 0).then_some((i, Text { rva, text })),
                1..=0x7f => n,
                0x80 => {
                    i += 2;
                    u16::from_le_bytes([*b.get(i - 2)?, *b.get(i - 1)?]) as usize
                }
                0xc0..=0xcf => {
                    i += (n & 1) * 4 + (n & 2) + (n & 4) / 2 + (n & 8) / 4;
                    holes += 1;
                    text.push_str(if n & 7 == 0 { "{}" } else { "{:..}" });
                    continue;
                }
                _ => return None,
            };
            let part = std::str::from_utf8(b.get(i..i + len)?).ok()?;
            if !part.bytes().all(is_text) {
                return None;
            }
            text.push_str(part);
            i += len;
        }
        None
    }

    fn slice_at(&self, slot: u32) -> Option<Text> {
        let p = self.pe.pointer(slot)?;
        let len = self.pe.u64(slot.checked_add(8)?).filter(|l| (3..=65536).contains(l))? as usize;
        self.text_at(p, Some(len))
    }

    fn chunk_text(&self, rva: u32) -> Option<Text> {
        self.text_at(self.start_before(rva)?, None).filter(|t| t.text.len() >= 8 && t.text.is_ascii() && t.rva + t.text.len() as u32 > rva)
    }

    fn describe(&self, code: &[Instruction], n: usize, rva: u32) -> Option<String> {
        if let Some(n) = self.saved_name(rva) {
            return Some(n);
        }
        if let Some(i) = self.pe.imports.get(&rva).or_else(|| self.classes.names.get(&rva).filter(|_| !self.pe.is_exec(rva))) {
            return Some(i.clone());
        }
        if self.pe.is_exec(rva) {
            return Some(format!("code {}", self.label(rva)));
        }
        if let Some((p, l, line)) = location(&self.pe, rva) {
            return Some(format!("{}:{line}", self.text_at(p, Some(l as usize))?.text));
        }
        if let Some(t) = self.slice_at(rva) {
            return Some(format!("-> \"{}\"", cut(&t.text, 160)));
        }
        if code.get(n).is_some_and(|i| refs(&self.pe, i)[1].is_some_and(|(_, k)| k == MEM)) {
            return self.chunk_text(rva).map(|t| format!("in \"{}\"", cut(&t.text, 160)));
        }
        self.literal(code, n, rva).map(|t| format!("\"{}\"", cut(&t.text, 160)))
    }

    fn literal(&self, code: &[Instruction], n: usize, rva: u32) -> Option<Text> {
        let near = (n + 1..n + 5).chain(n.saturating_sub(2)..n).filter_map(|k| code.get(k));
        let lens = near.filter(|i| i.mnemonic() == iced_x86::Mnemonic::Mov && i.op0_kind() == OpKind::Register && matches!(i.op1_kind(), OpKind::Immediate32 | OpKind::Immediate32to64));
        let t = lens.map(|i| i.immediate(1) as usize).filter(|l| (3..=4096).contains(l)).find_map(|l| self.text_at(rva, Some(l)));
        t.or_else(|| self.template_at(rva).map(|t| t.1)).or_else(|| self.text_at(rva, None))
    }

    fn users(&self, rva: u32) -> BTreeMap<u32, bool> {
        let mut out = BTreeMap::new();
        for &p in index::targets(&self.pe.ptrs, rva) {
            let slot = p as u32;
            let l = self.idx.xrefs();
            let table = l[..l.partition_point(|&x| index::target(x) <= slot)].last().map(|&x| index::target(x)).filter(|t| slot - t <= 256);
            for f in table.into_iter().flat_map(|t| self.idx.xrefs_to(t)).filter_map(|&x| self.func_of(from(x))) {
                out.insert(f, table != Some(slot));
            }
        }
        out.extend(self.idx.xrefs_to(rva).iter().filter_map(|&x| Some((self.func_of(from(x))?, false))));
        out
    }

    fn summary(&self) -> String {
        let r = self.idx.ranges();
        let parts = self.idx.frags().len();
        let mut files: Vec<&[u8]> = self.idx.sources().iter().map(|s| &self.pe.at(s.path)[..s.len as usize]).collect();
        files.dedup();
        let mut o = format!(
            "{} MB, base 0x{:x}, entry {}\n{} functions, plus {parts} cleanup/split parts attached to them\n{} references, {} imports, {} exports, {} Rust source files named, {} Go function names, {} C++ class tables\nSections:\n",
            self.pe.file_len() >> 20, self.pe.base, self.va(self.pe.entry), r.len() - parts, self.idx.xrefs().len(), self.pe.imports.len(), self.pe.exports.len(), files.len(), self.pe.go_names.len(), self.classes.tables.len()
        );
        for s in &self.pe.secs {
            let _ = writeln!(o, "  {:<9} {} {:>9} KB{}", s.name, self.va(s.va), s.vsize >> 10, if s.exec { "  code" } else { "" });
        }
        o
    }

    fn search_strings(&self, a: &Value) -> Res {
        let q = text_arg(a, "query")?;
        let regex = a["regex"].as_bool() == Some(true);
        let build = |p: &str| {
            RegexBuilder::new(p).case_insensitive(a["case_sensitive"].as_bool() != Some(true)).size_limit(1 << 24).build().map_err(|e| format!("bad regular expression: {e}"))
        };
        let mut pats = vec![(build(&if regex { q.to_string() } else { regex::escape(q) })?, false)];
        if !regex && q.is_ascii() {
            let wide: String = q.chars().map(|c| format!("{}\\x00", regex::escape(&c.to_string()))).collect();
            pats.push((build(&wide)?, true));
        }
        const STEP: usize = 1 << 20;
        const OVERLAP: usize = 4096;
        let mut chunks = Vec::new();
        for s in self.pe.secs.iter().filter(|s| !s.exec && s.name != ".pdata" && s.name != ".reloc") {
            let len = self.pe.at(s.va).len();
            chunks.extend((0..len).step_by(STEP).map(|o| (s.va + o as u32, STEP)));
        }
        let mut hits: Vec<(u32, bool)> = chunks
            .par_iter()
            .flat_map_iter(|&(rva, step)| {
                let b = self.pe.at(rva);
                let b = &b[..b.len().min(step + OVERLAP)];
                let found = pats.iter().flat_map(move |(p, w)| p.find_iter(b).filter(move |m| m.start() < step && !m.is_empty()).map(move |m| (rva + m.start() as u32, *w)));
                found.take(20_000).collect::<Vec<_>>()
            })
            .collect();
        hits.par_sort_unstable();
        let mut found: BTreeMap<u32, (u32, bool)> = BTreeMap::new();
        for (p, wide) in hits {
            let s = self.start_before(p).filter(|&s| p - s < 4096).filter(|&s| {
                let Some(b) = self.pe.at(s).get(..(p - s) as usize) else { return false };
                if !wide && self.template_at(s).is_some_and(|(len, _)| s + len as u32 > p) {
                    return true;
                }
                if wide { b.len() % 2 == 0 && b.chunks_exact(2).all(|c| c != [0, 0]) } else { b.iter().all(|&c| is_text(c)) }
            });
            found.entry(s.unwrap_or(p)).or_insert((p, s.is_some()));
        }
        let mut rows: Vec<(u32, u32, BTreeMap<u32, bool>)> = found.into_iter().map(|(s, (p, known))| (s, p, if known { self.users(s) } else { BTreeMap::new() })).collect();
        rows.sort_by_key(|r| (r.2.is_empty(), r.0));
        let mut o = format!("{} strings match, {} used by known functions\n", rows.len(), rows.iter().filter(|r| !r.2.is_empty()).count());
        page(&mut o, a, &rows, |o, (s, p, users)| {
            let known = index::targets(&self.pe.ptrs, *s).iter().find_map(|&x| self.slice_at(x as u32));
            let t = known.filter(|t| t.rva == *s && t.text.len() > (p - s) as usize).or_else(|| self.template_at(*s).filter(|(len, _)| s + *len as u32 > *p).map(|t| t.1)).or_else(|| self.text_at(*s, None)).map_or(String::new(), |t| t.text);
            let skip = if t.len() > 160 { t.char_indices().take_while(|(i, _)| *i + 40 < (p - s) as usize).count() } else { 0 };
            let shown: String = t.chars().skip(skip).collect();
            let _ = write!(o, "{} \"{}{}\"", self.va(*s), if skip > 0 { "..." } else { "" }, cut(&shown, 160));
            if !users.is_empty() {
                let list: Vec<String> = users.iter().take(4).map(|(f, near)| format!("{}{}{}", self.label(*f), if *near { "~" } else { "" }, self.hint(*f))).collect();
                let _ = write!(o, "\n    used by {}{}", list.join("\n            "), if users.len() > 4 { format!(" and {} more (xrefs)", users.len() - 4) } else { String::new() });
            }
            o.push('\n');
        });
        if rows.iter().any(|r| r.2.values().any(|&n| n)) {
            o.push_str("~ = probable: the function loads a table that contains this string nearby\n");
        }
        Ok(o)
    }

    fn search_sources(&self, a: &Value) -> Res {
        let norm = |s: &str| s.replace('\\', "/").to_ascii_lowercase();
        let q = norm(text_arg(a, "query")?);
        let path = |s: &index::Source| String::from_utf8_lossy(&self.pe.at(s.path)[..s.len as usize]).into_owned();
        let files: Vec<(String, &[index::Source])> = self
            .idx
            .sources()
            .chunk_by(|x, y| x.len == y.len && (x.path == y.path || path(x) == path(y)))
            .map(|c| (path(&c[0]), c))
            .filter(|(p, _)| norm(p).contains(&q))
            .collect();
        let count = |c: &[index::Source]| c.chunk_by(|x, y| x.func == y.func).count();
        if let [(p, c)] = &files[..] {
            let funcs: Vec<&[index::Source]> = c.chunk_by(|x, y| x.func == y.func).collect();
            let mut o = format!("{p}\n{} functions mention it (inlined copies included)\n", funcs.len());
            page(&mut o, a, &funcs, |o, f| {
                let lines: Vec<String> = f.iter().take(12).map(|s| s.line.to_string()).collect();
                let _ = writeln!(o, "{} lines {}", self.label(f[0].func), lines.join(","));
            });
            return Ok(o);
        }
        let mut o = format!("{} source files match\n", files.len());
        page(&mut o, a, &files, |o, (p, c)| {
            let _ = writeln!(o, "{:>6} functions  {p}", count(c));
        });
        Ok(o)
    }

    fn search_names(&self, a: &Value) -> Res {
        let q = text_arg(a, "query")?.to_ascii_lowercase();
        let saved = self.notes.items.iter().map(|(r, n)| (r, &n.name));
        let all: BTreeMap<&u32, &String> = self.classes.names.iter().chain(&self.pe.go_names).chain(&self.pe.exports).chain(saved.filter(|(_, n)| !n.is_empty())).collect();
        let mut v: Vec<(&String, &u32)> = all.into_iter().filter(|(_, n)| n.to_ascii_lowercase().contains(&q)).map(|(r, n)| (n, r)).collect();
        v.sort();
        let mut o = format!("{} names match\n", v.len());
        page(&mut o, a, &v, |o, (n, r)| {
            let _ = writeln!(o, "{} {n}", self.va(**r));
        });
        Ok(o)
    }

    fn search_imports(&self, a: &Value) -> Res {
        let q = text_arg(a, "query")?.to_ascii_lowercase();
        let mut v: Vec<(&String, u32)> = self.pe.imports.iter().filter(|(_, n)| n.to_ascii_lowercase().contains(&q)).map(|(&r, n)| (n, r)).collect();
        v.sort();
        let mut o = format!("{} imports match\n", v.len());
        page(&mut o, a, &v, |o, (n, r)| {
            let _ = writeln!(o, "{} {n}  {} references", self.va(*r), self.idx.xrefs_to(*r).len());
        });
        Ok(o)
    }

    fn class_info(&self, table: &Table) -> String {
        let mut o = format!("{}  {}, table of {} virtual functions\n", self.va(table.at), table.title(), table.funcs.len());
        let related = |derived: bool| {
            let other = self.classes.tables.iter().filter(|t| t.at != table.at && if derived { t.extends(table) } else { table.extends(t) });
            other.map(|t| self.label(t.at)).collect::<Vec<_>>()
        };
        section(&mut o, "Base classes", &related(false), 20);
        section(&mut o, "Derived classes", &related(true), 40);
        section(&mut o, "Virtual functions", &table.funcs.iter().enumerate().map(|(n, &f)| format!("{n}: {}", self.label(f))).collect::<Vec<_>>(), 200);
        let users: BTreeSet<u32> = self.idx.xrefs_to(table.at).iter().filter_map(|&x| self.func_of(from(x))).collect();
        section(&mut o, "Used by (constructors and destructors)", &users.iter().map(|&f| self.label(f)).collect::<Vec<_>>(), 20);
        o
    }

    fn function_info(&self, rva: u32) -> Res {
        if let Some(t) = self.classes.tables.iter().find(|t| t.at == rva) {
            return Ok(self.class_info(t));
        }
        let f = self.func_of(rva).ok_or(format!("{} is not inside a known function; try xrefs or read_memory", self.va(rva)))?;
        let pieces = self.idx.pieces(f);
        let main = pieces[0];
        let mut o = format!("Function {}  {} bytes", self.label(f), main.end - main.begin);
        if pieces.len() > 1 {
            let _ = write!(o, " + {} cleanup/split parts ({} bytes)", pieces.len() - 1, pieces[1..].iter().map(|p| p.end - p.begin).sum::<u32>());
        }
        if main.found == 1 {
            o.push_str("  (end is an estimate)");
        }
        o.push('\n');
        for p in &pieces {
            for (r, n) in self.notes.items.range(p.begin..p.end).filter(|(_, n)| !n.text.is_empty()) {
                let _ = writeln!(o, "Note at {}: {}", self.va(*r), n.text);
            }
        }
        let (mut sources, mut strings, mut calls, mut apis) = (BTreeMap::<String, BTreeSet<u32>>::new(), Vec::new(), BTreeMap::<u32, usize>::new(), BTreeSet::new());
        let mut indirect = 0;
        for p in &pieces {
            let code: Vec<Instruction> = decode(&self.pe, p.begin, p.end).collect();
            for (n, i) in code.iter().enumerate() {
                indirect += (i.is_call_near_indirect() && !i.is_ip_rel_memory_operand()) as usize;
                for (t, k) in refs(&self.pe, i).into_iter().flatten() {
                    if let Some(name) = self.pe.imports.get(&t) {
                        apis.insert(name.clone());
                    } else if k == CALL || k == JUMP {
                        if self.func_of(t) != Some(f) || (k == CALL && t == f) {
                            *calls.entry(t).or_default() += 1;
                        }
                    } else if let Some((path, l, line)) = location(&self.pe, t) {
                        sources.entry(String::from_utf8_lossy(&self.pe.at(path)[..l as usize]).into_owned()).or_default().insert(line);
                    } else if k == MEM {
                        strings.extend(self.chunk_text(t).map(|t| format!("{} \"{}\"", self.va(t.rva), cut(&t.text, 160))));
                    } else if k == ADDR && !self.pe.is_exec(t) {
                        strings.extend(self.describe(&code, n, t).filter(|s| s.contains('"')).map(|s| format!("{} {s}", self.va(t))));
                    }
                }
            }
        }
        let mut seen = BTreeSet::new();
        strings.retain(|s| seen.insert(s.clone()));
        let callers: BTreeSet<u32> = self.idx.xrefs_to(f).iter().filter_map(|&x| self.func_of(from(x))).collect();
        let stored = index::targets(&self.pe.ptrs, f);
        let mut show = |title: &str, items: Vec<String>, max: usize| section(&mut o, title, &items, max);
        show("Source files, including inlined code", sources.iter().map(|(p, l)| format!("{p}: {}", l.iter().take(15).map(u32::to_string).collect::<Vec<_>>().join(","))).collect(), 25);
        show("Strings", strings, 40);
        show("Windows API", apis.into_iter().collect(), 40);
        show("Calls", calls.iter().map(|(&t, n)| format!("{}{}{}", self.label(t), if *n > 1 { format!(" x{n}") } else { String::new() }, self.hint(t))).collect(), 40);
        show("Called from", callers.iter().map(|&c| format!("{}{}", self.label(c), self.hint(c))).collect(), 20);
        let labels = |v: Vec<u32>| v.into_iter().map(|f| self.label(f)).collect();
        show("In the virtual function tables of", self.classes.uses(f).iter().map(|u| format!("{}, function {}", self.label(self.classes.tables[u.1 as usize].at), u.2)).collect(), 12);
        show("Replaces, from base classes", labels(self.classes.versions(f, false)), 12);
        show("Replaced in derived classes by", labels(self.classes.versions(f, true)), 40);
        show("Address stored in data (vtables, callbacks)", stored.iter().map(|&p| self.va(p as u32)).collect(), 8);
        if indirect > 0 {
            let _ = writeln!(o, "{indirect} calls through registers or vtables cannot be resolved here{}", if self.classes.tables.is_empty() { "" } else { "; if the object's class is known, a call through table offset 0x18 is its virtual_3 (offset / 8)" });
        }
        Ok(o)
    }

    fn hint(&self, func: u32) -> String {
        let Some(r) = self.idx.range_at(func).filter(|r| r.begin == func) else { return String::new() };
        let lib = |p: &str| p.contains("library") || p.contains("rustc");
        let mut best: Option<String> = None;
        for i in decode(&self.pe, r.begin, r.end.min(r.begin + 16384)) {
            let Some((t, _)) = refs(&self.pe, &i)[1] else { continue };
            let Some((p, l, line)) = location(&self.pe, t) else { continue };
            let p = String::from_utf8_lossy(&self.pe.at(p)[..l as usize]).into_owned();
            let done = !lib(&p);
            if done || best.is_none() {
                best = Some(format!("  [{p}:{line}]"));
            }
            if done {
                break;
            }
        }
        best.unwrap_or_default()
    }

    fn xrefs(&self, a: &Value) -> Res {
        let t = self.address(a)?;
        let code = self.idx.xrefs_to(t);
        let data = index::targets(&self.pe.ptrs, t);
        let mut o = format!("{}: {} references from code, {} from data\n", self.label(t), code.len(), data.len());
        let all: Vec<(bool, u64)> = code.iter().map(|&x| (true, x)).chain(data.iter().map(|&x| (false, x))).collect();
        page(&mut o, a, &all, |o, &(is_code, x)| {
            if is_code {
                let at = from(x);
                let f = self.func_of(at).unwrap_or(at);
                let _ = writeln!(o, "{} {} in {}{}", self.va(at), ["call", "jump", "address", "read/write"][kind(x) as usize], self.label(f), self.hint(f));
            } else {
                let users = self.users(t).len();
                let _ = writeln!(o, "{} pointer stored in data ({users} functions reach this target in total)", self.va(x as u32));
            }
        });
        Ok(o)
    }

    fn disassemble(&self, a: &Value) -> Res {
        let rva = self.address(a)?;
        let Some(f) = self.func_of(rva) else {
            return Err(format!("{} is not inside a known function; try read_memory", self.va(rva)));
        };
        let mut pieces: Vec<Range> = self.idx.pieces(f);
        let total = pieces.len();
        if a["cleanup"].as_bool() != Some(true) {
            pieces.retain(|p| p.begin == f || (p.begin..p.end).contains(&rva));
        }
        let (skip, limit) = (num(a, "offset", 0, usize::MAX), num(a, "limit", 200, 2000).max(1));
        let mut fmt = IntelFormatter::new();
        fmt.options_mut().set_hex_prefix("0x");
        fmt.options_mut().set_hex_suffix("");
        fmt.options_mut().set_uppercase_hex(false);
        fmt.options_mut().set_branch_leading_zeros(false);
        fmt.options_mut().set_rip_relative_addresses(false);
        fmt.options_mut().set_space_after_operand_separator(true);
        let (mut o, mut n, mut s) = (format!("Function {}{}\n", self.label(f), self.hint(f)), 0usize, String::new());
        for p in &pieces {
            let code: Vec<Instruction> = decode(&self.pe, p.begin, p.end).collect();
            if p.begin != f && n >= skip && n < skip.saturating_add(limit) {
                let _ = writeln!(o, "-- part at {}", self.va(p.begin));
            }
            for (k, i) in code.iter().enumerate() {
                n += 1;
                if n <= skip || n > skip.saturating_add(limit) {
                    continue;
                }
                if let Some(note) = self.notes.items.get(&((i.ip() - self.pe.base) as u32)).filter(|n| !n.text.is_empty()) {
                    let _ = writeln!(o, "    ; NOTE {}", note.text.replace('\n', "\n    ; "));
                }
                s.clear();
                fmt.format(i, &mut s);
                let _ = write!(o, "{:x}  {s}", i.ip());
                for (t, kd) in refs(&self.pe, i).into_iter().flatten() {
                    let note = if kd == CALL || kd == JUMP { self.name(t) } else { self.describe(&code, k, t) };
                    if let Some(note) = note {
                        let _ = write!(o, "  ; {note}");
                    }
                }
                o.push('\n');
            }
        }
        if skip.saturating_add(limit) < n {
            let _ = writeln!(o, "... {} more instructions; pass offset={}", n - skip - limit, skip + limit);
        }
        if pieces.len() < total {
            let _ = writeln!(o, "{} exception cleanup or split parts hidden; pass cleanup=true to see them", total - pieces.len());
        }
        Ok(o)
    }

    fn annotate(&mut self, a: &Value) -> Res {
        let mut rva = self.address(a)?;
        let (name, text) = (a["name"].as_str().map(str::trim), a["note"].as_str().map(str::trim));
        if name.is_none() && text.is_none() {
            return Err("give a name, a note, or both".into());
        }
        if let (Some(_), None, Some(f)) = (name, text, self.func_of(rva)) {
            rva = f;
        } else if name.is_some_and(|n| !n.is_empty()) && self.func_of(rva).is_some_and(|f| f != rva) {
            return Err(format!("{} is in the middle of function {}; name the function and add the note separately", self.va(rva), self.label(self.func_of(rva).unwrap())));
        }
        if let Some(n) = name.filter(|n| !n.is_empty()) {
            let ok = n.len() <= 120 && n.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') && n.chars().all(|c| c.is_ascii_alphanumeric() || "_:.$".contains(c));
            if !ok {
                return Err("names use letters, digits, _ : . $, start with a letter or _, and have at most 120 characters".into());
            }
            if n.chars().all(|c| c.is_ascii_hexdigit()) {
                return Err(format!("{n} would be read as a hex address; choose another name"));
            }
        }
        if text.is_some_and(|t| t.len() > 4000) {
            return Err("notes can have at most 4000 characters".into());
        }
        let va = |r: u32| format!("0x{:x}", self.pe.base + r as u64);
        let anchor = self.anchor(rva);
        let saved = self.notes.update(rva, |all, note| {
            if let Some(n) = name {
                if let Some((&r, _)) = all.iter().find(|(&r, x)| r != rva && !n.is_empty() && x.name == n) {
                    return Err(format!("{n} is already the name of {}", va(r)));
                }
                note.name = n.into();
            }
            if let Some(t) = text {
                note.text = t.into();
            }
            note.from.clear();
            note.anchor = Some(anchor);
            Ok(())
        })?;
        let show = |s: &str| if s.is_empty() { "(none)".to_string() } else { s.to_string() };
        Ok(format!("Saved for {}\nname: {}\nnote: {}\n", va(rva), show(&saved.name), show(&saved.text)))
    }

    fn list_notes(&self, a: &Value) -> Res {
        let q = a["query"].as_str().unwrap_or("").to_lowercase();
        let v: Vec<_> = self.notes.items.iter().filter(|(_, n)| n.name.to_lowercase().contains(&q) || n.text.to_lowercase().contains(&q)).collect();
        let mut o = format!("{} saved names and notes match, stored in {}\n", v.len(), self.notes.file().display());
        page(&mut o, a, &v, |o, (&r, n)| {
            let from = if n.from.is_empty() { String::new() } else { format!("  [carried over, {}]", n.from) };
            let _ = writeln!(o, "{} {}{from}{}", self.va(r), n.name, if n.text.is_empty() { String::new() } else { format!("\n    {}", n.text.replace('\n', "\n    ")) });
        });
        o.push_str(&self.other_notes());
        Ok(o)
    }

    fn other_notes(&self) -> String {
        let fresh = |o: &&notes::Other| !self.notes.carried.contains(&file_name(&o.file));
        self.notes.others(None).first().filter(fresh).map_or(String::new(), |o| {
            format!("\n{} names and notes are saved for another version of this program ({}, last at {}). Call carry_notes to bring them over.\n", o.items.len(), file_name(&o.file), o.program)
        })
    }

    fn add_anchors(&mut self) {
        let todo: Vec<u32> = self.notes.items.iter().filter(|(_, n)| n.anchor.is_none()).map(|(&r, _)| r).collect();
        if !todo.is_empty() {
            let made: Vec<_> = todo.par_iter().map(|&r| (r, self.anchor(r))).collect();
            let _ = self.notes.edit(|items, _| {
                for (r, a) in made {
                    if let Some(n) = items.get_mut(&r) {
                        n.anchor.get_or_insert(a);
                    }
                }
                Ok(())
            });
        }
    }

    fn carry_notes(&mut self, a: &Value) -> Res {
        let from = a["from"].as_str().map(str::trim).filter(|f| !f.is_empty());
        let mut others = self.notes.others(from);
        if others.is_empty() {
            return Err(match from {
                Some(f) => format!("no saved notes found for {f}; give the path the program had, or a file in {}", self.notes.file().parent().unwrap().display()),
                None => "no notes are saved for another version of a program with this file name; pass from to choose one".into(),
            });
        }
        let old = others.swap_remove(0);
        let source = file_name(&old.file);
        let was = |r: u32| format!("0x{:x}", old.base + r as u64);
        let what = |n: &notes::Note| if n.name.is_empty() { format!("note \"{}\"", cut(&n.text, 60)) } else { n.name.clone() };
        let items: Vec<(u32, &notes::Note)> = old.items.iter().map(|(&r, n)| (r, n)).collect();
        let empty = Default::default();
        let found = self.locate(&items.iter().map(|(_, n)| n.anchor.as_ref().unwrap_or(&empty)).collect::<Vec<_>>());
        let (mut done, mut unsure, mut kept) = (vec![], vec![], vec![]);
        let mut claims: HashMap<u32, usize> = HashMap::new();
        found.iter().filter_map(|f| f.place).for_each(|p| *claims.entry(p.1).or_default() += 1);
        let mut new = vec![];
        for ((r, n), f) in items.iter().zip(&found) {
            match f.place.filter(|p| claims[&p.1] == 1) {
                Some((s, at)) => new.push((*r, at, s, notes::Note { name: n.name.clone(), text: n.text.clone(), anchor: Some(self.anchor(at)), from: format!("{:.0}% similar", s * 100.0) })),
                None => {
                    let list: Vec<String> = f.maybe.iter().filter(|m| m.0 >= 0.25).take(3).map(|m| format!("{} {:.0}%", self.va(m.1), m.0 * 100.0)).collect();
                    let whose = if n.anchor.as_ref().is_some_and(|a| a.data || a.uses.iter().any(|u| u.index.is_some())) { "in or used by " } else { "" };
                    unsure.push(format!("{} (was {}): {}", what(n), was(*r), if list.is_empty() { "nothing similar found".into() } else { format!("maybe {whose}{}", list.join(", ")) }));
                }
            }
        }
        let base = self.pe.base;
        self.notes.edit(|items, carried| {
            for (r, at, s, n) in new {
                let taken = items.contains_key(&at) || !n.name.is_empty() && items.values().any(|x| x.name == n.name);
                if taken {
                    kept.push(format!("{} (was {})", what(&n), was(r)));
                } else {
                    done.push(format!("0x{:x} {} (was {}, {:.0}% similar)", base + at as u64, what(&n), was(r), s * 100.0));
                    items.insert(at, n);
                }
            }
            if !carried.contains(&source) {
                carried.push(source.clone());
            }
            Ok(())
        })?;
        let mut o = format!("Carried over {} of {} names and notes from {source} ({})\n", done.len(), items.len(), old.program);
        section(&mut o, "Saved", &done, 100);
        section(&mut o, "Unsure, so not saved; check the candidates, then use annotate", &unsure, 100);
        section(&mut o, "Already here, left as they are", &kept, 100);
        if !done.is_empty() {
            o.push_str("Matches are judged by similarity and can occasionally be wrong; list_notes marks them until annotate confirms them.\n");
        }
        Ok(o)
    }

    fn data_label(&self, code: &[Instruction], n: usize, rva: u32, k: u64) -> Option<(usize, String)> {
        if let Some(n) = self.saved_name(rva) {
            return Some((8, n));
        }
        if let Some(n) = self.classes.names.get(&rva) {
            return Some((8, ident(n)));
        }
        if let Some((p, l, line)) = location(&self.pe, rva) {
            let path = String::from_utf8_lossy(&self.pe.at(p)[..l as usize]).replace('\\', "/");
            let parts: Vec<&str> = path.split('/').collect();
            let from = parts.iter().rposition(|&s| s == "src").map_or(parts.len().saturating_sub(3), |i| i.saturating_sub(1));
            return Some((24, format!("\"{}:{line}\"", parts[from..].join("/"))));
        }
        if let Some(t) = self.slice_at(rva) {
            return Some((16, format!("&\"{}\"", cut(&t.text, 120))));
        }
        let t = (k == ADDR).then(|| self.literal(code, n, rva))??;
        if let Some((size, _)) = self.template_at(rva).filter(|(_, x)| x.text == t.text) {
            return Some((size, format!("\"{}\"", cut(&t.text, 120))));
        }
        let wide = self.pe.at(rva).get(1) == Some(&0);
        Some((if wide { t.text.encode_utf16().count() * 2 } else { t.text.len() }, format!("\"{}\"", cut(&t.text, 120))))
    }

    fn decompile(&self, a: &Value) -> Res {
        let rva = self.address(a)?;
        let f = self.func_of(rva).ok_or(format!("{} is not inside a known function; try read_memory", self.va(rva)))?;
        let mut parts = self.parts(rva);
        let mut failed = self.failed.lock().unwrap_or_else(|e| e.into_inner());
        if self.body(f).len() < HUGE && !failed.contains(&f) {
            match self.decompiled(f, None) {
                Ok(code) => return Ok(self.show_code(a, f, &code, "")),
                Err(e) if parts.len() < 2 => return Err(e),
                Err(_) => failed.insert(f),
            };
        }
        drop(failed);
        let n = parts.iter().position(|p| p.contains(&rva)).ok_or("this address is not code")?;
        let next = parts.get(n + 1).map_or(String::new(), |p| format!(" For the next part, decompile {}.", self.va(p.start)));
        let about = format!(
            "// This function is too large to decompile whole. This is part {} of {}: {} to {}.{next}\n// It starts with a switch listing where other parts enter; goto_ADDRESS() leaves for another part.\n// Values that only other parts use can be missing; check with disassemble.\n",
            n + 1, parts.len(), self.va(parts[n].start), self.va(parts[n].end)
        );
        let code = self.decompiled(f, Some(parts.swap_remove(n)))?;
        Ok(self.show_code(a, f, &code, &about))
    }

    fn body(&self, rva: u32) -> std::ops::Range<u32> {
        let all = self.idx.ranges();
        let at = all.partition_point(|r| r.begin <= rva);
        if self.func_of(rva).is_none() {
            return rva..rva;
        }
        let joined = |p: &&[Range]| p[0].func == p[1].func && p[0].end == p[1].begin;
        let before = all[..at].windows(2).rev().take_while(joined).count();
        let after = all[at - 1..].windows(2).take_while(joined).count();
        all[at - 1 - before].begin..all[at - 1 + after].end
    }

    fn parts(&self, rva: u32) -> Vec<std::ops::Range<u32>> {
        let r = self.body(rva);
        let (mut out, mut start) = (Vec::new(), r.start);
        for i in decode(&self.pe, r.start, r.end) {
            let next = (i.next_ip() - self.pe.base) as u32;
            if next < r.end && (next - start >= 2 * PART || leaves(&i) && next - start >= PART) {
                out.push(start..next);
                start = next;
            }
        }
        out.push(start..r.end);
        out
    }

    fn decompiled(&self, f: u32, part: Option<std::ops::Range<u32>>) -> Res {
        let (start, limit) = (std::time::Instant::now(), std::time::Duration::from_secs(45));
        let first = self.request(f, false, &part)?;
        let mut last = self.code.lock().unwrap_or_else(|e| e.into_inner());
        if last.0 != first {
            let mut result = crate::decompile::run(&first, limit);
            let retry = match &result {
                Ok(code) => part.is_none() && code.contains("Could not recover jumptable"),
                Err(e) => !e.contains("gave up"),
            };
            let full = if retry { self.request(f, true, &part)? } else { String::new() };
            if retry && full != first {
                result = crate::decompile::run(&full, limit.saturating_sub(start.elapsed())).or(result);
            }
            *last = (first, result?);
        }
        Ok(last.1.clone())
    }

    fn show_code(&self, a: &Value, f: u32, code: &str, about: &str) -> String {
        let lines: Vec<&str> = code.lines().collect();
        let (skip, limit) = (num(a, "offset", 0, usize::MAX), num(a, "limit", 400, 3000).max(1));
        let mut o = format!("// {}{}\n{about}", self.label(f), self.hint(f));
        if let Some(n) = self.notes.items.get(&f).filter(|n| !n.text.is_empty()) {
            let _ = writeln!(o, "// NOTE {}", n.text.replace('\n', "\n// "));
        }
        for l in lines.iter().skip(skip).take(limit) {
            let _ = writeln!(o, "{l}");
        }
        if skip.saturating_add(limit) < lines.len() {
            let _ = writeln!(o, "// ... {} more lines; pass offset={}", lines.len() - skip - limit, skip + limit);
        }
        o
    }

    fn request(&self, f: u32, all_switches: bool, part: &Option<std::ops::Range<u32>>) -> Res {
        let dir = crate::decompile::folder()?;
        let plain = |p: &Path| p.display().to_string().trim_start_matches(r"\\?\").to_string();
        let mut q = format!("spec {}\nfile {}\nabi {}\n", plain(&dir.join("spec")), plain(&self.path), if self.pe.is_go() { "golang" } else { "windows" });
        let base = self.pe.base;
        let va = |r: u32| base + r as u64;
        for s in &self.pe.secs {
            let _ = writeln!(q, "sec {:x} {:x} {:x} {:x} {}", va(s.va), s.raw, s.rsize, s.vsize.max(1), !s.write as u8);
        }
        let fname = |r: u32| self.name(r).map_or(format!("fn_{:x}", va(r)), |n| ident(&n));
        let (mut funcs, mut noret, mut returns, mut data, mut read) = (BTreeSet::new(), BTreeSet::new(), BTreeSet::new(), BTreeMap::new(), BTreeSet::new());
        let pieces = self.idx.pieces(f);
        let elsewhere = |t: u32| part.as_ref().is_some_and(|p| !p.contains(&t)) && self.func_of(t) == Some(f);
        let mut exits: BTreeSet<u32> = part.iter().map(|p| p.end).filter(|&t| elsewhere(t)).collect();
        let entries = part.as_ref().map_or(vec![], |p| self.entries(f, &pieces, p, !all_switches));
        for p in &pieces {
            if let Some(shown) = part {
                for (a, b) in [(p.begin, p.end.min(shown.start)), (p.begin.max(shown.end), p.end)] {
                    if a < b {
                        let _ = writeln!(q, "hide {:x} {:x}", va(a), va(b));
                    }
                }
            }
            let code: Vec<Instruction> = decode(&self.pe, p.begin, p.end).collect();
            for (n, i) in code.iter().enumerate() {
                if elsewhere((i.ip() - base) as u32) {
                    continue;
                }
                let is_jump = i.flow_control() == iced_x86::FlowControl::UnconditionalBranch;
                for (t, k) in refs(&self.pe, i).into_iter().flatten() {
                    if k == JUMP && elsewhere(t) {
                        exits.insert(t);
                    } else if k == CALL || k == JUMP {
                        if self.func_of(t) == Some(f) && t != f {
                            continue;
                        }
                        funcs.insert(t);
                        if k == JUMP && is_jump {
                            let _ = writeln!(q, "tail {:x}", i.ip());
                        }
                        let trap = code.get(n + 1).is_none_or(|x| matches!(x.mnemonic(), iced_x86::Mnemonic::Ud2 | iced_x86::Mnemonic::Int3));
                        if k == CALL && t != f {
                            if trap { noret.insert(t) } else { returns.insert(t) };
                        }
                    } else if let Some(name) = self.pe.imports.get(&t) {
                        data.insert(t, format!("import {:x} {}", va(t), ident(name)));
                    } else if self.pe.is_exec(t) {
                        funcs.extend(self.idx.range_at(t).filter(|r| r.begin == t).map(|r| r.begin));
                    } else if let Some((size, label)) = self.data_label(&code, n, t, k) {
                        data.entry(t).or_insert(format!("data {:x} {:x} {label}", va(t), size.max(1)));
                    } else if let Some(t) = (k == MEM).then(|| self.chunk_text(t)).flatten().filter(|t| read.insert(t.rva)) {
                        let _ = writeln!(q, "note {:x} copies or compares text from \"{}\"", i.ip(), cut(&t.text, 200).replace("*/", "* /"));
                    }
                }
                if let Some(targets) = self.switch_targets(&code, n, f, all_switches || part.is_some()) {
                    exits.extend(targets.iter().filter(|&&t| elsewhere(t)));
                    let list: Vec<String> = targets.iter().map(|&t| format!("{:x}", va(t))).collect();
                    let _ = writeln!(q, "switch {:x} {}", i.ip(), list.join(" "));
                }
                if i.is_jmp_near_indirect() && i.op0_kind() == OpKind::Memory && i.memory_index() == iced_x86::Register::None {
                    let _ = writeln!(q, "tail {:x}", i.ip());
                }
            }
            for (r, n) in self.notes.items.range(p.begin..p.end).filter(|(&r, n)| r != f && !n.text.is_empty()) {
                let _ = writeln!(q, "note {:x} {}", va(*r), n.text.replace("*/", "* /").replace(['\n', '\r'], " "));
            }
        }
        if entries.is_empty() {
            funcs.remove(&f);
        }
        for t in exits {
            let _ = writeln!(q, "exit {0:x} goto_{0:x}", va(t));
        }
        for t in funcs {
            let _ = writeln!(q, "func {:x} {}", va(t), fname(t));
            if self.is_stack_probe(t) {
                let _ = writeln!(q, "fixup {:x} alloca_probe", va(t));
            }
        }
        for &t in noret.difference(&returns) {
            let _ = writeln!(q, "noret {:x} {}", va(t), fname(t));
        }
        for d in data.values() {
            let _ = writeln!(q, "{d}");
        }
        let _ = writeln!(q, "go {:x} {}", va(f), fname(f));
        if !entries.is_empty() {
            let list: Vec<String> = entries.iter().map(|&t| format!("{:x}", va(t))).collect();
            q.truncate(q.trim_end().rfind('\n').map_or(0, |n| n + 1));
            let _ = writeln!(q, "parts {}\ngo {:x} {}_part", list.join(" "), va(f), fname(f));
        }
        Ok(q)
    }

    fn entries(&self, f: u32, pieces: &[Range], part: &std::ops::Range<u32>, unreferenced: bool) -> Vec<u32> {
        let (mut inside, mut out, mut heads) = (BTreeSet::new(), BTreeSet::from([part.start]), Vec::new());
        for p in pieces {
            let code: Vec<Instruction> = decode(&self.pe, p.begin, p.end).collect();
            for (n, i) in code.iter().enumerate() {
                let at = (i.ip() - self.pe.base) as u32;
                let jump = refs(&self.pe, i).into_iter().flatten().filter(|r| r.1 == JUMP).map(|r| r.0);
                let targets = jump.chain(self.switch_targets(&code, n, f, true).into_iter().flatten()).filter(|t| part.contains(t));
                if part.contains(&at) { inside.extend(targets) } else { out.extend(targets) }
                let padding = matches!(i.mnemonic(), iced_x86::Mnemonic::Int3 | iced_x86::Mnemonic::Nop);
                if n > 0 && part.contains(&at) && !padding && code[..n].iter().rev().find(|x| x.mnemonic() != iced_x86::Mnemonic::Nop).is_some_and(leaves) {
                    heads.push(at);
                }
            }
        }
        out.extend(heads.into_iter().filter(|h| unreferenced && !inside.contains(h)));
        out.into_iter().collect()
    }

    fn switch_targets(&self, code: &[Instruction], n: usize, f: u32, checked_too: bool) -> Option<Vec<u32>> {
        use iced_x86::{ConditionCode, Mnemonic};
        let is_table_load = |x: &Instruction| matches!(x.mnemonic(), Mnemonic::Movsxd | Mnemonic::Mov) && x.memory_index_scale() == 4 && x.op1_kind() == OpKind::Memory && x.memory_size().size() == 4;
        let i = &code[n];
        if !i.is_jmp_near_indirect() || i.op0_kind() != OpKind::Register {
            return None;
        }
        let before = &code[n.saturating_sub(16)..n];
        let load = before.iter().rposition(|x| is_table_load(x))?;
        if !checked_too && before.iter().any(|x| x.is_jcc_short_or_near() && matches!(x.condition_code(), ConditionCode::a | ConditionCode::ae | ConditionCode::b | ConditionCode::be)) {
            return None;
        }
        let (base, shift) = (before[load].memory_base(), before[load].memory_displacement64() as u32);
        let load = n.saturating_sub(16) + load;
        let table = code[..load].iter().rev().find(|x| x.mnemonic() == Mnemonic::Lea && x.op0_register() == base && x.is_ip_rel_memory_operand())?;
        let origin = self.pe.to_rva(table.ip_rel_memory_address())?;
        let table = origin.checked_add(shift)?;
        let next = if shift == 0 {
            self.start_after(table)
        } else {
            code.iter().filter(|x| is_table_load(x)).map(|x| origin.saturating_add(x.memory_displacement64() as u32)).filter(|&t| t > table).min().unwrap_or(u32::MAX)
        };
        let end = next.min(table.saturating_add(4 * 2048));
        let targets: Vec<u32> = (table..end)
            .step_by(4)
            .map_while(|e| Some(origin.wrapping_add(self.pe.u32(e)?)).filter(|&t| self.func_of(t) == Some(f)))
            .collect();
        (!targets.is_empty()).then_some(targets)
    }

    fn is_stack_probe(&self, f: u32) -> bool {
        let b = self.pe.at(f);
        b.starts_with(&[0x48, 0x83, 0xec, 0x10, 0x4c, 0x89, 0x14, 0x24]) || b.starts_with(&[0x51, 0x50, 0x48, 0x3d, 0x00, 0x10, 0x00, 0x00])
    }

    fn read_memory(&self, a: &Value) -> Res {
        let rva = self.address(a)?;
        let b = self.pe.at(rva);
        let b = &b[..b.len().min(num(a, "length", 128, 4096))];
        if b.is_empty() {
            return Err(format!("{} has no bytes in the file (it is filled in at run time)", self.va(rva)));
        }
        let mut o = String::new();
        for (k, c) in b.chunks(16).enumerate() {
            let hex: Vec<String> = c.iter().map(|x| format!("{x:02x}")).collect();
            let txt: String = c.iter().map(|&x| if (0x20..0x7f).contains(&x) { x as char } else { '.' }).collect();
            let _ = writeln!(o, "{}  {:<47}  {txt}", self.va(rva + 16 * k as u32), hex.join(" "));
        }
        Ok(o)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn system(name: &str) -> PathBuf {
        PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join("System32").join(name)
    }
    fn setup(dir: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("fastre-test-{dir}-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }
    pub(crate) fn open(path: &Path, cache: &Path) -> Result<Bin, String> {
        let pe = Pe::open(path)?;
        let (idx, _) = Index::open(&pe, cache, "t", &|_| {})?;
        let notes = Notes::open(cache, path, idx.hash(), pe.base)?;
        Ok(Bin { classes: Classes::load(&pe, &idx), pe, idx, notes, path: path.into(), code: Default::default(), failed: Default::default(), stamp: stamp(path)? })
    }

    #[test]
    fn follows_import_to_function_and_string() {
        let d = setup("follow");
        let b = open(&system("whoami.exe"), &d).unwrap();
        let (&slot, name) = b.pe.imports.iter().find(|(&r, _)| b.idx.xrefs_to(r).len() > 1).unwrap();
        for &x in b.idx.xrefs_to(slot) {
            let f = b.func_of(from(x)).unwrap();
            assert!(b.function_info(f).unwrap().contains(name.as_str()));
        }
        let l = b.idx.xrefs().iter().filter(|&&x| kind(x) == ADDR).find_map(|&x| b.text_at(index::target(x), None).filter(|t| t.text.len() >= 12));
        let r = b.search_strings(&json!({"query": l.unwrap().text})).unwrap();
        assert!(r.contains("used by 0x"), "{r}");
        let r = b.search_strings(&json!({"query": "Microsoft Corporation"})).unwrap();
        assert!(!r.starts_with("0 strings"), "{r}");
        drop(b);
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn index_is_reused_only_for_identical_content() {
        let d = setup("reuse");
        let f = d.join("a.exe");
        let mut bytes = std::fs::read(system("whoami.exe")).unwrap();
        std::fs::write(&f, &bytes).unwrap();
        let built = |f: &Path| Index::open(&Pe::open(f).unwrap(), &d, "a", &|_| {}).unwrap().1;
        assert!(built(&f));
        assert!(!built(&f));
        let n = bytes.len() / 2;
        bytes[n] ^= 1;
        std::fs::write(&f, &bytes).unwrap();
        assert!(built(&f), "one changed byte must give a new index");
        std::fs::write(d.join("keep-me.idx"), "x").unwrap();
        for n in 0..8 {
            bytes[n + 100] ^= 1;
            std::fs::write(&f, &bytes).unwrap();
            assert!(built(&f));
            assert!(!built(&f), "the newest index is kept");
        }
        let saved = std::fs::read_dir(&d).unwrap().flatten().filter(|e| e.path().extension().is_some_and(|x| x == "idx")).count();
        assert_eq!(saved, 6, "five indexes and the file that is not ours");
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn notes_are_shared_checked_and_never_lost() {
        let d = setup("notes");
        let (mut a, mut b) = (open(&system("whoami.exe"), &d).unwrap(), open(&system("whoami.exe"), &d).unwrap());
        let r: Vec<u32> = a.idx.ranges().iter().filter(|r| r.func == r.begin && r.end - r.begin > 40).map(|r| r.begin).take(3).collect();
        let inside = json!({"address": a.va(r[0] + 5), "name": "first_fn"});
        a.annotate(&inside).unwrap();
        b.annotate(&json!({"address": b.va(r[1]), "name": "second_fn", "note": "line one\nline two"})).unwrap();
        let time = std::fs::metadata(a.notes.file()).unwrap().modified().unwrap();
        for n in 0..20 {
            a.annotate(&json!({"address": a.va(r[0]), "note": format!("{n}")})).unwrap();
            b.annotate(&json!({"address": b.va(r[1]), "note": format!("line one\nline two {n}")})).unwrap();
            for x in [&a, &b] {
                std::fs::File::options().write(true).open(x.notes.file()).unwrap().set_modified(time).unwrap();
            }
            a.notes.refresh().unwrap();
            assert!(a.notes.items[&r[1]].text.ends_with(&format!("two {n}")));
        }
        assert_eq!(a.notes.items.len(), 2);
        assert_eq!(a.address(&json!({"address": "first_fn"})), Ok(r[0]));
        assert!(a.function_info(r[1]).unwrap().contains("line two"));
        assert!(a.disassemble(&json!({"address": "second_fn"})).unwrap().contains("NOTE line one"));
        for bad in ["second_fn", "has space", "1abc", "face", "x\ngo 0"] {
            assert!(a.annotate(&json!({"address": a.va(r[2]), "name": bad})).is_err(), "{bad}");
        }
        a.annotate(&json!({"address": "second_fn", "name": "", "note": ""})).unwrap();
        assert_eq!(a.notes.items.len(), 1);
        std::fs::write(a.notes.file(), "{ damaged").unwrap();
        assert!(a.annotate(&inside).is_err());
        assert_eq!(std::fs::read(a.notes.file()).unwrap(), b"{ damaged");
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn notes_follow_a_patched_program() {
        let d = setup("carry");
        let mut old = open(&system("whoami.exe"), &d).unwrap();
        let (&import, _) = old.pe.imports.iter().find(|(_, n)| n.ends_with("!GetTokenInformation")).unwrap();
        let x = from(old.idx.xrefs_to(import)[0]);
        let f = old.func_of(x).unwrap();
        let text = old.idx.xrefs().iter().filter(|&&x| kind(x) == ADDR).map(|&x| index::target(x)).find(|&t| old.text_at(t, None).is_some_and(|t| t.text.len() > 12)).unwrap();
        old.annotate(&json!({"address": old.va(f), "name": "token_info"})).unwrap();
        old.annotate(&json!({"address": old.va(x), "note": "asks for the token here"})).unwrap();
        old.annotate(&json!({"address": old.va(text), "name": "some_text", "note": "shown to the user"})).unwrap();
        let saved = Notes::open(&d, &system("whoami.exe"), old.idx.hash(), old.pe.base).unwrap();
        assert_eq!(saved.items, old.notes.items, "descriptions survive saving");

        let mut raw = std::fs::read(system("whoami.exe")).unwrap();
        let (s, end) = (old.pe.section(f).unwrap(), old.idx.range_at(f).unwrap().end);
        let at = (end - 3 - s.va + s.raw) as usize;
        raw[at..at + 2].copy_from_slice(&[0x90, 0x90]);
        let path = d.join("whoami.exe");
        std::fs::write(&path, raw).unwrap();
        let mut new = open(&path, &d).unwrap();
        assert!(new.notes.items.is_empty() && new.other_notes().contains("3 names and notes"));
        let taken = new.idx.ranges().iter().find(|r| r.func == r.begin && r.begin != f).unwrap().begin;
        new.annotate(&json!({"address": new.va(taken), "name": "mine"})).unwrap();
        let out = new.carry_notes(&json!({})).unwrap();
        assert!(out.starts_with("Carried over 3 of 3"), "{out}");
        assert_eq!(new.address(&json!({"address": "token_info"})), Ok(f));
        assert_eq!(new.address(&json!({"address": "some_text"})), Ok(text));
        assert_eq!(new.notes.items[&x].text, "asks for the token here");
        assert!(new.list_notes(&json!({})).unwrap().contains("carried over") && new.other_notes().is_empty());
        assert_eq!(new.name(taken).unwrap(), "mine");
        assert!(new.carry_notes(&json!({})).unwrap().starts_with("Carried over 0 of 3"));
        assert!(new.carry_notes(&json!({"from": "C:/nothing.exe"})).is_err());
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn decompiles_with_names_and_imports() {
        let d = setup("decompile");
        let mut b = open(&system("whoami.exe"), &d).unwrap();
        let (&import, _) = b.pe.imports.iter().find(|(_, n)| n.ends_with("!GetTokenInformation")).unwrap();
        let f = b.idx.xrefs_to(import).iter().find_map(|&x| b.func_of(from(x))).unwrap();
        let a = json!({"address": b.va(f)});
        if crate::decompile::folder().is_err() {
            eprintln!("decompiler not installed: skipped");
            assert!(b.decompile(&a).unwrap_err().contains("not installed"));
            return;
        }
        b.annotate(&json!({"address": b.va(f), "name": "token_info", "note": "reads */ the token"})).unwrap();
        let c = b.decompile(&json!({"address": "token_info", "limit": 3000})).unwrap();
        assert!(c.contains("token_info(") && c.contains("GetTokenInformation") && c.contains("NOTE reads"), "{c}");
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn addresses_up_to_2_gb_fit_in_the_index() {
        let (last, at) = (i32::MAX as u32, i32::MAX as u64);
        let list = [index::pack(last - 1, MEM << 31 | at), index::pack(last, CALL << 31 | 5), index::pack(last, MEM << 31 | at)];
        assert!(list.is_sorted() && index::targets(&list, last) == &list[1..]);
        assert_eq!((index::target(list[2]), from(list[2]), kind(list[2])), (last, last, MEM));
    }

    #[test]
    fn large_functions_are_shown_in_parts() {
        let d = setup("parts");
        let b = open(&system("ntdll.dll"), &d).unwrap();
        let split = b.idx.ranges().windows(2).find(|p| p[0].begin == p[0].func && p[1].func == p[0].func && p[0].end == p[1].begin).unwrap();
        let whole = b.body(split[0].begin);
        assert!(whole.start == split[0].begin && whole.end >= split[1].end && b.body(split[1].begin) == whole);
        let r = *b.idx.ranges().iter().filter(|r| r.func == r.begin).max_by_key(|r| r.end - r.begin).unwrap();
        let parts = b.parts(r.begin);
        assert!(parts.len() > 1 && parts[0].start == r.begin && parts.last().unwrap().end == r.end);
        assert!(parts.windows(2).all(|p| p[0].end == p[1].start && b.parts(p[1].start) == parts));
        if crate::decompile::folder().is_ok() {
            b.failed.lock().unwrap().insert(r.begin);
            for p in &parts {
                let c = b.decompile(&json!({"address": b.va(p.start), "limit": 3000})).unwrap();
                assert!(c.contains(&format!("of {}: {} to {}", parts.len(), b.va(p.start), b.va(p.end))), "{c}");
                for i in decode(&b.pe, p.start, p.end).filter(|i| i.is_call_near()) {
                    let t = b.pe.to_rva(i.near_branch64()).unwrap();
                    assert!(c.contains(&b.name(t).map_or(format!("{:x}", i.near_branch64()), |n| ident(&n))), "call at {:x} is missing", i.ip());
                }
            }
        }
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn jump_tables_lead_to_instructions() {
        let d = setup("switch");
        let b = open(&system("ntdll.dll"), &d).unwrap();
        let (mut tables, mut good, mut all) = (0, 0, 0);
        for r in b.idx.ranges() {
            let f = b.func_of(r.begin).unwrap();
            let code: Vec<Instruction> = decode(&b.pe, r.begin, r.end).collect();
            for n in 0..code.len() {
                let Some(targets) = b.switch_targets(&code, n, f, true) else { continue };
                tables += 1;
                for t in targets.into_iter().filter(|t| (r.begin..r.end).contains(t)) {
                    all += 1;
                    good += code.iter().any(|i| i.ip() == t as u64 || i.ip() == b.pe.base + t as u64) as usize;
                }
            }
        }
        assert!(tables > 10 && good == all, "{tables} tables, {good} of {all} targets are instructions");
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn go_names_are_read_and_checked() {
        let d = setup("go");
        let mut file = std::fs::read(system("whoami.exe")).unwrap();
        let pe = Pe::open(&system("whoami.exe")).unwrap();
        let sec = |n: &str| pe.secs.iter().find(|s| s.name == n).unwrap();
        let (text, data, at) = (sec(".text"), sec(".data").raw as usize, sec(".rdata").raw as usize + 4104);
        let funcs = pe.runtime_functions();
        let (names_at, list_at) = (72, 72 + 32 * funcs.len());
        let mut table = vec![0u8; list_at + 16 * funcs.len()];
        table[..8].copy_from_slice(&[0xf1, 0xff, 0xff, 0xff, 0, 0, 1, 8]);
        for (n, v) in [(0, funcs.len() as u64), (2, pe.base + text.va as u64), (3, names_at as u64), (7, list_at as u64)] {
            table[8 + 8 * n..16 + 8 * n].copy_from_slice(&v.to_le_bytes());
        }
        for (i, f) in funcs.iter().enumerate() {
            let name = format!("main.(*App).Step{i}");
            table[names_at + 32 * i..][..name.len()].copy_from_slice(name.as_bytes());
            let (start, info) = (f.0 - text.va, 8 * funcs.len() + 8 * i);
            for (o, v) in [(8 * i, start), (8 * i + 4, info as u32), (info, start), (info + 4, 32 * i as u32)] {
                table[list_at + o..][..4].copy_from_slice(&v.to_le_bytes());
            }
        }
        file[data..data + 14].copy_from_slice(b"\xff Go buildinf:");
        file[at..at + table.len()].copy_from_slice(&table);
        let path = d.join("go.exe");
        let load = |f: &[u8]| {
            std::fs::write(&path, f).unwrap();
            open(&path, &d).unwrap()
        };
        let b = load(&file);
        assert_eq!(b.pe.go_names.len(), funcs.len());
        let want = b.va(funcs[3].0);
        assert!(b.search_names(&json!({"query": "app).step3"})).unwrap().contains(&format!("{want} main.(*App).Step3\n")));
        for name in ["main.(*App).Step3", "main.__App_.Step3"] {
            assert_eq!(b.address(&json!({"address": name})).unwrap(), funcs[3].0);
        }
        drop(b);
        let mut newer = file.clone();
        newer[at + 24..at + 32].fill(0);
        assert!(load(&newer).pe.go_names.is_empty());
        newer[data + 64..data + 72].copy_from_slice(&(pe.base + sec(".rdata").va as u64 + 4104).to_le_bytes());
        newer[data + 240..data + 248].copy_from_slice(&(pe.base + text.va as u64).to_le_bytes());
        assert_eq!(load(&newer).pe.go_names.len(), funcs.len());
        let mut wrong = file.clone();
        wrong[at + 24] ^= 1;
        assert!(load(&wrong).pe.go_names.is_empty(), "names that do not fit the functions are not used");
        for i in 0..72 + 40 {
            let mut bad = file.clone();
            bad[at + if i < 72 { i } else { list_at + i - 72 }] ^= 0xff;
            let _ = load(&bad).summary();
        }
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn damaged_files_never_panic() {
        let d = setup("damaged");
        let good = std::fs::read(system("whoami.exe")).unwrap();
        let mut seed = 0x1234_5678_9abc_def1u64;
        let mut rnd = |n: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed % n as u64) as usize
        };
        for round in 0..120 {
            let mut b = good.clone();
            for _ in 0..1 + rnd(24) {
                let at = if rnd(3) > 0 { rnd(1024) } else { rnd(b.len()) };
                b[at] = rnd(256) as u8;
            }
            if round % 4 == 0 {
                b.truncate(rnd(good.len()));
            }
            let f = d.join(format!("{round}.exe"));
            std::fs::write(&f, &b).unwrap();
            if let Ok(b) = open(&f, &d) {
                b.summary();
                let _ = b.search_strings(&json!({"query": "e"}));
                let _ = b.function_info(b.pe.entry);
                for r in b.idx.ranges().iter().step_by(40) {
                    let _ = b.disassemble(&json!({"address": b.va(r.begin), "cleanup": true}));
                }
            }
        }
        std::fs::remove_dir_all(d).unwrap();
    }
}
