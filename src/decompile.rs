use std::io::{Read, Write};
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const NO_WINDOW: u32 = 0x0800_0000;

pub fn folder() -> Result<PathBuf, String> {
    let d = match std::env::var_os("FASTRE_DECOMPILER") {
        Some(d) => PathBuf::from(d),
        None => std::env::current_exe().map_err(|e| e.to_string())?.with_file_name("decompiler"),
    };
    if d.join("fastre-decomp.exe").is_file() {
        Ok(d)
    } else {
        Err(format!("the decompiler is not installed in {}; use disassemble instead", d.display()))
    }
}

pub fn run(request: &str, limit: Duration) -> Result<String, String> {
    let exe = folder()?.join("fastre-decomp.exe");
    let mut child = Command::new(exe)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(NO_WINDOW)
        .spawn()
        .map_err(|e| format!("cannot start the decompiler: {e}"))?;
    let read = |mut r: Box<dyn Read + Send>| {
        std::thread::spawn(move || {
            let mut b = Vec::new();
            let _ = r.read_to_end(&mut b);
            String::from_utf8_lossy(&b).into_owned()
        })
    };
    let (out, err) = (read(Box::new(child.stdout.take().unwrap())), read(Box::new(child.stderr.take().unwrap())));
    let _ = child.stdin.take().unwrap().write_all(request.as_bytes());
    let start = Instant::now();
    let status = loop {
        if let Some(s) = child.try_wait().map_err(|e| e.to_string())? {
            break s;
        }
        if start.elapsed() > limit {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("the decompiler gave up after {} s; use disassemble for this function", limit.as_secs()));
        }
        std::thread::sleep(Duration::from_millis(3));
    };
    let (out, err) = (out.join().unwrap_or_default(), err.join().unwrap_or_default());
    if status.success() && !out.trim().is_empty() {
        Ok(tidy(&out))
    } else {
        let why = err.trim();
        Err(format!("the decompiler failed: {}", if why.is_empty() { format!("{status}") } else { why.into() }))
    }
}

fn tidy(code: &str) -> String {
    let (mut out, mut decls, mut state) = (String::new(), Vec::<(String, Vec<String>)>::new(), 0);
    for l in code.trim().lines() {
        let mut l = l.trim_end_matches('\r');
        if l.trim_start().starts_with("/*") {
            l = l.strip_prefix(&" ".repeat(18)).unwrap_or(l);
        }
        if state == 0 && l == "{" {
            state = 1;
        } else if state == 1 {
            if let Some((ty, name)) = l.trim().strip_suffix(';').and_then(|d| d.split_once(' ')) {
                match decls.iter_mut().find(|d| d.0 == ty) {
                    Some(d) => d.1.push(name.into()),
                    None => decls.push((ty.into(), vec![name.into()])),
                }
                continue;
            }
            state = 2;
            for (ty, names) in &decls {
                out.push_str(&format!("  {ty} {};\n", names.join(", ")));
            }
        }
        out.push_str(l);
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn declarations_are_joined_and_code_is_kept() {
        let c = "\nint f(void)\n\n{\n  u64 a;\n  char b;\n  u64 *c;\n  \n  a = 1;\n  g(a);\n}\n";
        assert_eq!(super::tidy(c), "int f(void)\n\n{\n  u64 a, *c;\n  char b;\n  \n  a = 1;\n  g(a);\n}\n");
    }
}
