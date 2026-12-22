use crate::matching::Anchor;
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

#[derive(Clone, Default, PartialEq, Debug)]
pub struct Note {
    pub name: String,
    pub text: String,
    pub anchor: Option<Anchor>,
    pub from: String,
}

pub struct Other {
    pub file: PathBuf,
    pub program: String,
    pub base: u64,
    pub items: BTreeMap<u32, Note>,
}

pub struct Notes {
    file: PathBuf,
    program: String,
    base: u64,
    seen: Option<SystemTime>,
    pub items: BTreeMap<u32, Note>,
    pub carried: Vec<String>,
}

pub fn dir() -> PathBuf {
    std::env::var_os("FASTRE_NOTES").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(std::env::var_os("USERPROFILE").unwrap_or_default()).join(".fastre").join("notes"))
}

impl Notes {
    pub fn open(dir: &Path, program: &Path, hash: u64, base: u64) -> Result<Notes, String> {
        let stem: String = program.file_stem().unwrap_or_default().to_string_lossy().chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '_' }).take(40).collect();
        let mut n = Notes { file: dir.join(format!("{stem}-{hash:016x}.json")), program: program.display().to_string(), base, seen: None, items: BTreeMap::new(), carried: vec![] };
        n.refresh()?;
        Ok(n)
    }

    pub fn file(&self) -> &Path {
        &self.file
    }

    pub fn refresh(&mut self) -> Result<(), String> {
        let now = std::fs::metadata(&self.file).and_then(|m| m.modified()).ok();
        let settled = now.and_then(|t| t.elapsed().ok()).is_some_and(|age| age.as_secs() >= 3);
        if now != self.seen || !settled {
            (self.items, self.carried) = self.read()?;
            self.seen = now;
        }
        Ok(())
    }

    fn read(&self) -> Result<(BTreeMap<u32, Note>, Vec<String>), String> {
        let raw = match std::fs::read(&self.file) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Default::default()),
            r => r.map_err(|e| format!("cannot read notes in {}: {e}", self.file.display()))?,
        };
        let bad = || format!("the notes file {} is damaged; fix or move it, it will not be overwritten", self.file.display());
        let v: Value = serde_json::from_slice(&raw).map_err(|_| bad())?;
        let items = parse(&v, self.base).ok_or_else(bad)?;
        Ok((items, v["carried"].as_array().into_iter().flatten().filter_map(|c| Some(c.as_str()?.to_string())).collect()))
    }

    pub fn update(&mut self, rva: u32, change: impl FnOnce(&BTreeMap<u32, Note>, &mut Note) -> Result<(), String>) -> Result<Note, String> {
        self.edit(|items, _| {
            let mut note = items.get(&rva).cloned().unwrap_or_default();
            change(items, &mut note)?;
            items.insert(rva, note.clone());
            Ok(note)
        })
    }

    pub fn edit<T>(&mut self, change: impl FnOnce(&mut BTreeMap<u32, Note>, &mut Vec<String>) -> Result<T, String>) -> Result<T, String> {
        let io = |e: std::io::Error| format!("cannot save notes in {}: {e}", self.file.display());
        std::fs::create_dir_all(self.file.parent().unwrap()).map_err(io)?;
        let lock = File::create(self.file.with_extension("lock")).map_err(io)?;
        lock.lock().map_err(io)?;
        let (mut items, mut carried) = self.read()?;
        let out = change(&mut items, &mut carried)?;
        items.retain(|_, n| !n.name.is_empty() || !n.text.is_empty());
        let one = |n: &Note| {
            let mut v = json!({"name": n.name, "note": n.text});
            if !n.from.is_empty() {
                v["from"] = json!(n.from);
            }
            if let Some(a) = &n.anchor {
                v["anchor"] = a.to_json();
            }
            v
        };
        let map: Map<String, Value> = items.iter().map(|(r, n)| (format!("0x{:x}", self.base + *r as u64), one(n))).collect();
        let text = serde_json::to_string_pretty(&json!({"program": self.program, "base": format!("0x{:x}", self.base), "carried": carried, "items": map})).unwrap();
        let tmp = self.file.with_extension("tmp");
        std::fs::write(&tmp, text).and_then(|_| std::fs::rename(&tmp, &self.file)).map_err(io)?;
        self.seen = std::fs::metadata(&self.file).and_then(|m| m.modified()).ok();
        (self.items, self.carried) = (items, carried);
        Ok(out)
    }

    pub fn others(&self, wanted: Option<&str>) -> Vec<Other> {
        let own = self.file.file_name().unwrap_or_default().to_string_lossy().into_owned();
        let stem = |n: &str| n.strip_suffix(".json").and_then(|n| n.rsplit_once('-')).map(|(s, _)| s.to_ascii_lowercase());
        let plain = |p: &str| p.trim_start_matches(r"\\?\").replace('/', "\\").to_ascii_lowercase();
        let mut found: Vec<(SystemTime, PathBuf)> = std::fs::read_dir(self.file.parent().unwrap())
            .into_iter()
            .flatten()
            .flatten()
            .filter(|e| {
                let n = e.file_name().to_string_lossy().into_owned();
                n != own && stem(&n).is_some_and(|s| wanted.is_some() || Some(s) == stem(&own))
            })
            .filter_map(|e| Some((e.metadata().ok()?.modified().ok()?, e.path())))
            .collect();
        found.sort_unstable_by(|a, b| b.cmp(a));
        found
            .into_iter()
            .filter_map(|(_, file)| {
                let v: Value = serde_json::from_slice(&std::fs::read(&file).ok()?).ok()?;
                let base = v["base"].as_str().and_then(|b| u64::from_str_radix(b.trim_start_matches("0x"), 16).ok()).unwrap_or(0x1_4000_0000);
                let o = Other { program: v["program"].as_str()?.trim_start_matches(r"\\?\").to_string(), base, items: parse(&v, base)?, file };
                let fits = wanted.is_none_or(|w| plain(w) == plain(&o.program) || plain(w) == plain(&o.file.display().to_string()) || Some(w) == o.file.file_name().and_then(|n| n.to_str()));
                (fits && !o.items.is_empty()).then_some(o)
            })
            .collect()
    }
}

fn parse(v: &Value, base: u64) -> Option<BTreeMap<u32, Note>> {
    let mut out = BTreeMap::new();
    for (k, n) in v["items"].as_object()? {
        let va = u64::from_str_radix(k.trim_start_matches("0x"), 16).ok()?;
        let rva = va.checked_sub(base).and_then(|r| u32::try_from(r).ok())?;
        let s = |f: &str| n[f].as_str().unwrap_or("").to_string();
        out.insert(rva, Note { name: s("name"), text: s("note"), anchor: Anchor::from_json(&n["anchor"]), from: s("from") });
    }
    Some(out)
}
