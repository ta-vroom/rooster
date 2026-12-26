use pklr::{
    Error, EvalCapabilities, Evaluator, Result,
    lexer::{TokenKind, lex_named},
};
use rooster_common::config::GeneratorConfig;
use std::{
    fs, io,
    io::Write,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

const ADMIN: &str = "/etc/rooster";
const VENDOR: &str = "/usr/share/rooster";
const STARTER: &str = "amends \"rooster:default\"\n";
const EMBEDDED: &[(&str, &str)] = &[
    ("Rooster.pkl", include_str!("../../../pkl/Rooster.pkl")),
    ("default.pkl", include_str!("../../../pkl/default.pkl")),
    (
        "profiles/minimal.pkl",
        include_str!("../../../pkl/profiles/minimal.pkl"),
    ),
    (
        "profiles/universal.pkl",
        include_str!("../../../pkl/profiles/universal.pkl"),
    ),
    (
        "profiles/rescue.pkl",
        include_str!("../../../pkl/profiles/rescue.pkl"),
    ),
];

#[derive(clap::Args, Default)]
pub struct Selection {
    /// Explicit Pkl file instead of automatic discovery
    #[arg(short, long, global = true, conflicts_with = "profile")]
    config: Option<PathBuf>,
    /// Named profile from /etc/rooster, /usr/share/rooster or the binary
    #[arg(long, global = true)]
    profile: Option<String>,
}

#[derive(clap::Subcommand)]
pub enum Action {
    /// Check Pkl evaluation, config types and hook selection
    Validate,
    /// Print effective settings as JSON
    Show {
        /// Emit compact JSON instead of indented JSON
        #[arg(long)]
        json: bool,
    },
    /// List the modules used by this configuration
    Sources,
    /// Create /etc/rooster/rooster.pkl without overwriting existing files
    Init,
}

pub fn run(action: Action, selection: Selection) -> io::Result<()> {
    if matches!(action, Action::Init) {
        if selection.config.is_some() || selection.profile.is_some() {
            return Err(io::Error::other(
                "config init does not accept a config or profile",
            ));
        }
        fs::create_dir_all(ADMIN)?;
        let path = Path::new(ADMIN).join("rooster.pkl");
        fs::File::create_new(&path)?.write_all(STARTER.as_bytes())?;
        println!("Created {}", path.display());
        return Ok(());
    }
    let (config, sources) = load(selection)?;
    match action {
        Action::Validate => {
            crate::builder::resolve_configured_hooks(&config)?;
            println!("Configuration valid");
        }
        Action::Show { json: true } => println!("{}", serde_json::to_string(&config)?),
        Action::Show { json: false } => println!("{}", serde_json::to_string_pretty(&config)?),
        Action::Sources => {
            for source in sources {
                println!("{source}");
            }
        }
        Action::Init => unreachable!(),
    }
    Ok(())
}

pub fn load(selection: Selection) -> io::Result<(GeneratorConfig, Vec<String>)> {
    evaluate(selection, Path::new(ADMIN), Path::new(VENDOR))
}

fn exists(path: &Path) -> io::Result<bool> {
    match path.symlink_metadata() {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(io::Error::new(e.kind(), format!("{}: {e}", path.display()))),
    }
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

type Sources = Arc<Mutex<Vec<String>>>;

#[derive(Clone)]
struct Modules {
    roots: Vec<PathBuf>,
    sources: Sources,
}

impl Modules {
    fn read(&self, path: &Path) -> Result<String> {
        let real = path.canonicalize().map_err(|e| Error::Io(path.into(), e))?;
        if !self.roots.iter().any(|root| real.starts_with(root))
            || real.extension().is_none_or(|ext| ext != "pkl")
        {
            return Err(Error::Eval(format!(
                "expected a .pkl module within a configuration directory: {}",
                path.display()
            )));
        }
        let text = fs::read_to_string(&real).map_err(|e| Error::Io(real.clone(), e))?;
        self.sources
            .lock()
            .unwrap()
            .push(real.display().to_string());
        normalize(text, &real.to_string_lossy())
    }
}

// pklr readers require hierarchical URIs. Expand only module specifiers,
// leaving user data, comments and ordinary relative paths untouched.
fn normalize(mut text: String, name: &str) -> Result<String> {
    if !text.contains("rooster:") {
        return Ok(text);
    }
    let tokens = lex_named(&text, name)?;
    for (i, token) in tokens.iter().enumerate().rev() {
        let TokenKind::StringLit(uri) = &token.kind else {
            continue;
        };
        if !uri.starts_with("rooster:") || uri.starts_with("rooster:/") {
            continue;
        }
        let previous = i.checked_sub(1).map(|idx| &tokens[idx].kind);
        let module = match previous {
            Some(TokenKind::KwAmends | TokenKind::KwExtends | TokenKind::KwImport) => true,
            Some(TokenKind::LParen) if i >= 2 => tokens[i - 2].kind == TokenKind::KwImport,
            _ => false,
        };
        if module && let Some(pos) = text[token.offset..token.end].find("rooster:") {
            text.insert(token.offset + pos + "rooster:".len(), '/');
        }
    }
    Ok(text)
}

// Only local module reads are needed. No resource, network or process access.
impl EvalCapabilities for Modules {
    fn read_to_string(&mut self, path: &Path) -> Result<String> {
        self.read(path)
    }
    fn path_exists(&mut self, path: &Path) -> Result<bool> {
        path.try_exists().map_err(|e| Error::Io(path.into(), e))
    }
    fn canonicalize(&mut self, path: &Path) -> Result<PathBuf> {
        path.canonicalize().map_err(|e| Error::Io(path.into(), e))
    }
    fn read_env(&mut self, _: &str) -> Result<Option<String>> {
        Ok(None)
    }
    fn fetch_text(&mut self, _: &str) -> Result<String> {
        Err(Error::Eval("remote modules disabled".into()))
    }
    fn fetch_bytes(&mut self, _: &str) -> Result<Vec<u8>> {
        Err(Error::Eval("remote resources disabled".into()))
    }
    fn temp_dir(&mut self, _: &str) -> Result<PathBuf> {
        Err(Error::Eval("temporary directories disabled".into()))
    }
}

fn evaluate(
    selection: Selection,
    admin: &Path,
    vendor: &Path,
) -> io::Result<(GeneratorConfig, Vec<String>)> {
    let local = admin.join("rooster.pkl");
    let mut path = selection.config;
    let entry = if let Some(profile) = selection.profile {
        if !valid_name(&profile) {
            return Err(io::Error::other("invalid profile name"));
        }
        format!("amends \"rooster:profiles/{profile}\"")
    } else {
        if path.is_none() && exists(&local)? {
            path = Some(local);
        }
        STARTER.to_owned()
    };
    let mut roots = vec![admin.to_owned(), vendor.to_owned()];
    if let Some(file) = &path {
        let absolute = std::path::absolute(file)?;
        roots.push(absolute.parent().unwrap_or(admin).to_owned());
    }
    let sources = Sources::default();
    let modules = Modules {
        roots: roots.iter().filter_map(|r| r.canonicalize().ok()).collect(),
        sources: sources.clone(),
    };
    let mut evaluator = Evaluator::with_capabilities(modules.clone());
    evaluator.set_allowed_resources(vec![]);
    evaluator.set_allowed_modules(vec!["file:".into(), "rooster:".into()]);
    let vendor = vendor.to_owned();
    let admin = admin.to_owned();
    evaluator
        .set_module_reader("rooster", move |uri: &str| {
            let key = uri.trim_start_matches("rooster:/").trim_end_matches(".pkl");
            let file = match key {
                "default" => "default.pkl".to_owned(),
                "schema" | "Rooster" => "Rooster.pkl".to_owned(),
                _ if key.strip_prefix("profiles/").is_some_and(valid_name) => format!("{key}.pkl"),
                _ => return Err(Error::Eval(format!("unknown Rooster module {uri}"))),
            };
            for root in [&admin, &vendor] {
                if root == &admin && !file.starts_with("profiles/") {
                    continue;
                }
                let candidate = root.join(&file);
                if exists(&candidate).map_err(|e| Error::Io(candidate.clone(), e))? {
                    return modules.read(&candidate).map(Some);
                }
            }
            if let Some((_, text)) = EMBEDDED.iter().find(|(name, _)| *name == file) {
                modules
                    .sources
                    .lock()
                    .unwrap()
                    .push(format!("embedded:{file}"));
                return normalize(text.to_string(), uri).map(Some);
            }
            Ok(None)
        })
        .map_err(io::Error::other)?;
    let result = match &path {
        Some(file) => evaluator.eval_file(&std::path::absolute(file)?),
        None => evaluator.eval_source(
            &normalize(entry, "profile").map_err(io::Error::other)?,
            Path::new("/<rooster>"),
        ),
    };
    let loaded = sources.lock().unwrap().clone();
    let label = if loaded.is_empty() {
        path.as_deref()
            .unwrap_or(Path::new("rooster"))
            .display()
            .to_string()
    } else {
        loaded.join(" -> ")
    };
    let json = result
        .and_then(|v| v.try_to_json())
        .map_err(|e| io::Error::other(format!("{label}: {e}")))?;
    let config =
        serde_json::from_value(json).map_err(|e| io::Error::other(format!("{label}: {e}")))?;
    Ok((config, loaded))
}

#[cfg(test)]
pub fn test_file(file: PathBuf) -> GeneratorConfig {
    load(Selection {
        config: Some(file),
        profile: None,
    })
    .unwrap()
    .0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile(name: &str) -> Selection {
        Selection {
            profile: Some(name.into()),
            ..Default::default()
        }
    }

    #[test]
    fn embedded_settings_match_rust_and_profiles_inherit() {
        // Use distinct absent paths so no host configuration can affect tests.
        let root = std::env::temp_dir().join(format!("rooster-absent-{}", std::process::id()));
        let load = |s| evaluate(s, &root.join("etc"), &root.join("usr"));
        let (base, sources) = load(Selection::default()).unwrap();
        assert_eq!(base, GeneratorConfig::default());
        assert_eq!(sources, ["embedded:default.pkl", "embedded:Rooster.pkl"]);
        assert_eq!(load(profile("minimal")).unwrap().0, base);
        let rescue = load(profile("rescue")).unwrap().0;
        assert!(rescue.debug && rescue.universal && rescue.emergency_shell_enabled());
        assert_eq!(rescue.mount_timeout_secs, 60);
        for invalid in ["unknown", "../default", "", "/etc/foo", "a\"b"] {
            assert!(load(profile(invalid)).is_err());
        }
    }

    #[test]
    fn discovery_and_explicit_selection() {
        let root = std::env::temp_dir().join(format!("rooster-discovery-{}", std::process::id()));
        let admin = root.join("etc");
        let vendor = root.join("usr");
        fs::create_dir_all(admin.join("profiles")).unwrap();
        fs::create_dir_all(vendor.join("profiles")).unwrap();
        let load = |s| evaluate(s, &admin, &vendor).map(|(cfg, _)| cfg);
        fs::write(
            vendor.join("default.pkl"),
            "amends \"rooster:schema\"\nmount_timeout_secs = 42",
        )
        .unwrap();
        assert_eq!(load(Selection::default()).unwrap().mount_timeout_secs, 42);
        let local = admin.join("rooster.pkl");
        fs::write(&local, "amends \"base.pkl\"\ndebug = true").unwrap();
        fs::write(
            admin.join("base.pkl"),
            "amends \"rooster:default\"\nmodules = List(\"rooster:default\")",
        )
        .unwrap();
        let cfg = load(Selection::default()).unwrap();
        assert!(cfg.debug);
        assert_eq!(cfg.modules, ["rooster:default"]);
        assert_eq!(cfg.mount_timeout_secs, 42);

        fs::write(&local, "amends \"rooster:default\"\nunknown = true").unwrap();
        assert!(load(Selection::default()).is_err());
        fs::write(
            vendor.join("profiles/test.pkl"),
            "amends \"rooster:default\"",
        )
        .unwrap();
        assert_eq!(load(profile("test")).unwrap().mount_timeout_secs, 42);
        fs::write(
            admin.join("profiles/test.pkl"),
            "amends \"rooster:schema\"\ndebug = true",
        )
        .unwrap();
        assert!(load(profile("test")).unwrap().debug);

        let explicit = root.join("explicit.pkl");
        let select = || Selection {
            config: Some(explicit.clone()),
            profile: None,
        };
        assert!(load(select()).is_err());
        fs::write(&explicit, "compression = \"gzip\"").unwrap();
        assert_eq!(load(select()).unwrap().compression.to_string(), "gzip");
        for bad in [
            "amends \"https://example.org/test.pkl\"",
            "init_bin = read(\"env:HOME\")",
            "amends \"rooster:missing\"",
            "debug = 42",
            "typo = true",
        ] {
            fs::write(&explicit, bad).unwrap();
            assert!(load(select()).is_err(), "{bad}");
        }
        fs::write(root.join("outside.pkl"), "debug = true").unwrap();
        fs::write(&local, "amends \"../outside.pkl\"").unwrap();
        assert!(load(Selection::default()).is_err());
        fs::write(vendor.join("default.pkl"), "debug = ").unwrap();
        assert!(load(profile("universal")).is_err());
        fs::remove_dir_all(root).unwrap();
    }
}
