use crate::index::{target, Index};
use crate::pe::Pe;
use rayon::prelude::*;
use std::collections::HashMap;

pub struct Table {
    pub at: u32,
    pub class: String,
    pub bases: Vec<(u32, u32)>,
    pub funcs: Vec<u32>,
    kind: u32,
    offset: u32,
}

#[derive(Default)]
pub struct Classes {
    pub tables: Vec<Table>,
    pub names: HashMap<u32, String>,
    uses: Vec<(u32, u32, u32)>,
}

#[link(name = "dbghelp")]
extern "system" {
    fn UnDecorateSymbolName(name: *const u8, out: *mut u8, size: u32, flags: u32) -> u32;
}

const TYPE_ONLY: u32 = 0x2000;

fn readable(mangled: &str, flags: u32) -> String {
    static ONE_AT_A_TIME: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let name = format!("{mangled}\0");
    let mut out = [0u8; 4096];
    let _guard = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let n = unsafe { UnDecorateSymbolName(name.as_ptr(), out.as_mut_ptr(), out.len() as u32, flags) };
    let text = String::from_utf8_lossy(&out[..(n as usize).min(out.len())]);
    ["class ", "struct ", "union ", "enum "].iter().fold(text.into_owned(), |t, word| t.replace(word, ""))
}

impl Table {
    pub fn title(&self) -> String {
        format!("{}::vftable{}", self.class, self.part())
    }

    fn part(&self) -> String {
        if self.offset == 0 { String::new() } else { format!("_of_base_0x{:x}", self.offset) }
    }

    fn read(pe: &Pe, idx: &Index, slot: u32, locator: u32) -> Option<Table> {
        let field = |at: u32, n: u32| pe.u32(at.checked_add(4 * n)?);
        let (kind, tree) = (field(locator, 3)?, field(locator, 4)?);
        if !pe.at(kind.checked_add(16)?).starts_with(b".?A") {
            return None;
        }
        let list = field(tree, 3)?;
        let bases = (0..field(tree, 2)?.min(1024))
            .filter_map(|n| field(list, n))
            .filter(|&b| field(b, 3) == Some(u32::MAX))
            .filter_map(|b| Some((field(b, 0)?, field(b, 2)?)))
            .collect();
        let at = slot + 8;
        let funcs: Vec<u32> = (at..)
            .step_by(8)
            .take_while(|&s| s == at || idx.xrefs_to(s).is_empty())
            .map_while(|s| pe.pointer(s).filter(|&f| pe.is_exec(f)))
            .collect();
        (!funcs.is_empty()).then_some(Table { at, class: String::new(), bases, funcs, kind, offset: field(locator, 1)? })
    }

    pub fn extends(&self, base: &Table) -> bool {
        self.bases.iter().any(|&(kind, at)| kind == base.kind && at.checked_add(base.offset) == Some(self.offset))
    }
}

impl Classes {
    pub fn load(pe: &Pe, idx: &Index) -> Classes {
        let read = |&p: &u64| {
            let locator = target(p);
            let b = pe.at(locator);
            let found = b.get(..4) == Some(&[1, 0, 0, 0]) && b.get(20..24) == Some(&locator.to_le_bytes()) && !pe.is_exec(locator);
            found.then(|| Table::read(pe, idx, p as u32, locator))?
        };
        let mut tables: Vec<Table> = pe.ptrs.par_iter().filter_map(read).collect();
        tables.sort_by_key(|t| (t.kind, t.at));
        let mut seen = HashMap::new();
        for t in &mut tables {
            t.class = readable(&pe.cstr(t.kind + 17), TYPE_ONLY).chars().take(200).collect();
            let n = seen.entry(t.title()).or_insert(0);
            *n += 1;
            if *n > 1 {
                t.class += &format!("#{n}");
            }
        }
        let slots = |(n, t): (usize, &Table)| t.funcs.iter().enumerate().map(|(s, &f)| (f, n as u32, s as u32)).collect::<Vec<_>>();
        let mut uses: Vec<(u32, u32, u32)> = tables.iter().enumerate().flat_map(slots).collect();
        uses.par_sort_unstable();
        let mut c = Classes { names: tables.iter().map(|t| (t.at, t.title())).collect(), tables, uses };
        for group in c.uses.chunk_by(|a, b| a.0 == b.0) {
            if let Some((t, slot)) = c.owner(group) {
                c.names.insert(group[0].0, format!("{}::virtual_{slot}{}", t.class, t.part()));
            }
        }
        c
    }

    fn owner(&self, uses: &[(u32, u32, u32)]) -> Option<(&Table, usize)> {
        let table = |u: &(u32, u32, u32)| &self.tables[u.1 as usize];
        let first = uses.iter().min_by_key(|u| table(u).bases.len())?;
        uses.iter().all(|u| u.2 == first.2 && table(u).extends(table(first))).then_some((table(first), first.2 as usize))
    }

    pub fn uses(&self, func: u32) -> &[(u32, u32, u32)] {
        let a = self.uses.partition_point(|u| u.0 < func);
        &self.uses[a..a + self.uses[a..].partition_point(|u| u.0 == func)]
    }

    pub fn versions(&self, func: u32, derived: bool) -> Vec<u32> {
        let Some((own, slot)) = self.owner(self.uses(func)) else { return vec![] };
        let related = self.tables.iter().filter(|t| if derived { t.extends(own) } else { own.extends(t) });
        let mut v: Vec<u32> = related.filter_map(|t| t.funcs.get(slot).copied()).filter(|&f| f != func).collect();
        v.sort_unstable();
        v.dedup();
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn class_tables_match_exported_names() {
        let d = std::env::temp_dir().join(format!("fastre-test-classes-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let system = std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join("System32");
        let b = crate::tools::tests::open(&system.join("msvcp_win.dll"), &d).unwrap();
        let (mut tables, mut functions, mut named) = (0, 0, 0);
        for (&at, export) in &b.pe.exports {
            if export.starts_with("??_7") {
                let t = b.classes.tables.iter().find(|t| t.at == at).unwrap_or_else(|| panic!("no table for {export}"));
                let real = readable(export, 0);
                assert!(real.starts_with(&format!("const {}::`vftable'", t.class)), "{real} is not {}", t.class);
                tables += 1;
            } else if !b.classes.uses(at).is_empty() && readable(export, 0).contains("virtual ") {
                functions += 1;
                if let Some(n) = b.classes.names.get(&at) {
                    let class = n.rsplit_once("::virtual_").unwrap().0;
                    let real = readable(export, 0x1000);
                    assert!(real.starts_with(&format!("{class}::")), "{real} was called {n}");
                    named += 1;
                }
            }
        }
        assert!(tables > 20 && named > 50 && named * 4 > functions * 3, "{tables} tables, {named} of {functions} functions named");
        std::fs::remove_dir_all(d).unwrap();
    }
}
