use crate::log::Logger;
use crate::syscall;
use rooster_common::kmod::{
    ModuleDep, SoftDep, glob_match, normalize_mod_name, parse_modules_alias, parse_modules_dep,
    parse_modules_softdep,
};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};

pub trait ModuleBackend {
    fn load_file(&self, path: &Path, params: &str) -> io::Result<()>;
}

pub struct KernelBackend;

impl ModuleBackend for KernelBackend {
    fn load_file(&self, path: &Path, params: &str) -> io::Result<()> {
        let file = File::open(path)?;
        match syscall::finit_module(file.as_raw_fd(), params, 0) {
            Ok(()) => Ok(()),
            Err(e) if e.raw_os_error() == Some(libc::EEXIST) => Ok(()),
            Err(e) => Err(e),
        }
    }
}

pub struct ModuleLoader<B: ModuleBackend> {
    modules_dir: PathBuf,
    deps: HashMap<String, ModuleDep>,
    aliases_by_prefix: HashMap<String, Vec<(String, String)>>,
    wildcard_aliases: Vec<(String, String)>,
    seen_modaliases: HashSet<String>,
    softdeps: HashMap<String, SoftDep>,
    builtins: HashSet<String>,
    blacklist: HashSet<String>,
    module_params: HashMap<String, Vec<String>>,
    loaded: HashSet<String>,
    loading: HashSet<String>,
    backend: B,
}

fn has_glob_meta(s: &str) -> bool {
    s.bytes().any(|b| matches!(b, b'*' | b'?' | b'['))
}

impl<B: ModuleBackend> ModuleLoader<B> {
    pub fn from_dir(
        modules_dir: PathBuf,
        builtins: HashSet<String>,
        blacklist: HashSet<String>,
        module_params: HashMap<String, Vec<String>>,
        backend: B,
    ) -> Self {
        let deps = fs::read_to_string(modules_dir.join("modules.dep"))
            .map(|s| parse_modules_dep(&s))
            .unwrap_or_default();
        let raw_aliases = fs::read_to_string(modules_dir.join("modules.alias"))
            .map(|s| parse_modules_alias(&s))
            .unwrap_or_default();
        let softdeps = fs::read_to_string(modules_dir.join("modules.softdep"))
            .map(|s| parse_modules_softdep(&s))
            .unwrap_or_default();

        let mut aliases_by_prefix: HashMap<String, Vec<(String, String)>> = HashMap::new();
        let mut wildcard_aliases: Vec<(String, String)> = Vec::new();
        for (pattern, mod_name) in raw_aliases {
            if let Some((prefix, _)) = pattern.split_once(':')
                && !has_glob_meta(prefix)
            {
                aliases_by_prefix
                    .entry(prefix.to_string())
                    .or_default()
                    .push((pattern, mod_name));
            } else {
                wildcard_aliases.push((pattern, mod_name));
            }
        }

        Self {
            modules_dir,
            deps,
            aliases_by_prefix,
            wildcard_aliases,
            seen_modaliases: HashSet::new(),
            softdeps,
            builtins,
            blacklist,
            module_params,
            loaded: HashSet::new(),
            loading: HashSet::new(),
            backend,
        }
    }

    pub fn load_module(&mut self, name: &str, logger: Option<&Logger>) -> io::Result<()> {
        let norm = normalize_mod_name(name);
        if norm.is_empty()
            || self.loaded.contains(&norm)
            || self.builtins.contains(&norm)
            || self.blacklist.contains(&norm)
            || self.loading.contains(&norm)
        {
            return Ok(());
        }

        let Some(entry) = self.deps.get(&norm).cloned() else {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("module '{norm}' not found in modules.dep"),
            ));
        };

        self.loading.insert(norm.clone());

        // Best-effort pre softdeps.
        if let Some(sd) = self.softdeps.get(&norm).cloned() {
            for pre in sd.pre {
                if let Err(e) = self.load_module(&pre, logger)
                    && let Some(l) = logger
                {
                    l.debug(&format!("softdep pre '{pre}' for '{norm}' skipped: {e}"));
                }
            }
        }

        // Hard dependencies.
        for dep in &entry.deps {
            if let Err(e) = self.load_module(dep, logger) {
                self.loading.remove(&norm);
                return Err(e);
            }
        }

        let params = self
            .module_params
            .get(&norm)
            .map(|v| v.join(" "))
            .unwrap_or_default();
        let ko_path = self.modules_dir.join(&entry.path);
        let res = self.backend.load_file(&ko_path, &params);
        self.loading.remove(&norm);

        match res {
            Ok(()) => {
                self.loaded.insert(norm.clone());
                if let Some(l) = logger {
                    l.debug(&format!("loaded module {norm}"));
                }
            }
            Err(e) => {
                return Err(io::Error::new(
                    e.kind(),
                    format!("finit_module({}): {e}", ko_path.display()),
                ));
            }
        }

        // Best-effort post softdeps.
        if let Some(sd) = self.softdeps.get(&norm).cloned() {
            for post in sd.post {
                if let Err(e) = self.load_module(&post, logger)
                    && let Some(l) = logger
                {
                    l.debug(&format!("softdep post '{post}' for '{norm}' skipped: {e}"));
                }
            }
        }

        Ok(())
    }

    pub fn load_by_modalias(&mut self, modalias: &str, logger: Option<&Logger>) {
        if !self.seen_modaliases.insert(modalias.to_string()) {
            return;
        }

        let prefix_bucket = modalias
            .split_once(':')
            .and_then(|(prefix, _)| self.aliases_by_prefix.get(prefix));

        let mut matched: Vec<String> = Vec::new();
        for (pattern, mod_name) in prefix_bucket
            .into_iter()
            .flatten()
            .chain(self.wildcard_aliases.iter())
        {
            if glob_match(pattern, modalias) && !matched.contains(mod_name) {
                matched.push(mod_name.clone());
            }
        }
        for mod_name in matched {
            if let Err(e) = self.load_module(&mod_name, logger)
                && let Some(l) = logger
            {
                l.debug(&format!("modalias '{modalias}' -> '{mod_name}': {e}"));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    struct MockBackend {
        calls: RefCell<Vec<(PathBuf, String)>>,
    }

    impl MockBackend {
        fn new() -> Self {
            Self {
                calls: RefCell::new(Vec::new()),
            }
        }
    }

    impl ModuleBackend for MockBackend {
        fn load_file(&self, path: &Path, params: &str) -> io::Result<()> {
            self.calls
                .borrow_mut()
                .push((path.to_path_buf(), params.to_string()));
            Ok(())
        }
    }

    fn setup_temp_moddir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("rooster_mod_test_{}_{}", std::process::id(), name));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn resolves_hard_and_soft_deps_and_respects_blacklist_builtin_cycle() {
        let dir = setup_temp_moddir("deps");
        fs::write(
            dir.join("modules.dep"),
            "\
kernel/a.ko: kernel/b.ko kernel/builtin_mod.ko
kernel/b.ko: kernel/c.ko
kernel/c.ko: kernel/a.ko
kernel/pre_mod.ko:
kernel/post_mod.ko:
kernel/bad_mod.ko:
",
        )
        .unwrap();
        fs::write(
            dir.join("modules.softdep"),
            "softdep a pre: pre_mod missing_pre post: post_mod\n",
        )
        .unwrap();
        fs::write(dir.join("modules.alias"), "alias pci:v1234* a\n").unwrap();

        let builtins: HashSet<String> = ["builtin_mod".to_string()].into_iter().collect();
        let blacklist: HashSet<String> = ["bad_mod".to_string()].into_iter().collect();
        let mut params = HashMap::new();
        params.insert(
            "a".to_string(),
            vec!["foo=1".to_string(), "bar=2".to_string()],
        );

        let mut loader =
            ModuleLoader::from_dir(dir.clone(), builtins, blacklist, params, MockBackend::new());
        loader.load_by_modalias("pci:v1234abcd", None);
        loader.load_module("bad-mod", None).unwrap();

        let calls = loader.backend.calls.borrow();
        let loaded_paths: Vec<String> = calls
            .iter()
            .map(|(p, _)| p.file_name().unwrap().to_string_lossy().to_string())
            .collect();
        assert_eq!(
            loaded_paths,
            vec!["pre_mod.ko", "c.ko", "b.ko", "a.ko", "post_mod.ko"]
        );
        assert_eq!(calls[3].1, "foo=1 bar=2");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn indexes_aliases_by_prefix_supports_wildcards_and_deduplicates_modaliases() {
        let dir = setup_temp_moddir("alias_index");
        fs::write(
            dir.join("modules.dep"),
            "\
kernel/pci_drv.ko:
kernel/usb_drv.ko:
kernel/wild_drv.ko:
kernel/crypto_drv.ko:
",
        )
        .unwrap();
        fs::write(
            dir.join("modules.alias"),
            "\
alias pci:v00001AF4d00001001* pci_drv
alias usb:v1234p5678* usb_drv
alias *:v9999* wild_drv
alias crypto-aes* crypto_drv
",
        )
        .unwrap();

        let mut loader = ModuleLoader::from_dir(
            dir.clone(),
            HashSet::new(),
            HashSet::new(),
            HashMap::new(),
            MockBackend::new(),
        );

        assert!(loader.aliases_by_prefix.contains_key("pci"));
        assert!(loader.aliases_by_prefix.contains_key("usb"));
        assert_eq!(loader.wildcard_aliases.len(), 2);

        // Prefix-indexed lookup + duplicate suppression on repeated modalias.
        loader.load_by_modalias("pci:v00001AF4d00001001sv00001AF4", None);
        loader.load_by_modalias("pci:v00001AF4d00001001sv00001AF4", None);
        // Wildcard prefix lookup (glob in prefix before ':').
        loader.load_by_modalias("acpi:v9999foo", None);
        // Alias without ':' (e.g. crypto-*).
        loader.load_by_modalias("crypto-aes-xts", None);

        let calls = loader.backend.calls.borrow();
        let loaded_paths: Vec<String> = calls
            .iter()
            .map(|(p, _)| p.file_name().unwrap().to_string_lossy().to_string())
            .collect();
        assert_eq!(
            loaded_paths,
            vec!["pci_drv.ko", "wild_drv.ko", "crypto_drv.ko"]
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
