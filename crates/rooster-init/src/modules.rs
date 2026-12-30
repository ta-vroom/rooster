use crate::log::{Logger, debug_log};
use crate::syscall;
use rooster_common::kmod::{
    glob_match, iter_modules_alias, literal_prefix_end, normalize_mod_name, normalize_mod_name_cow,
    sub_prefix_len_for_bus,
};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io;
use std::ops::Range;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, mpsc};
use std::thread;

pub trait ModuleBackend {
    fn load_file(&self, path: &Path, params: &str) -> io::Result<()>;
}

#[derive(Clone, Copy)]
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

type AliasEntry = (Range<usize>, usize, Range<usize>);
type AliasRangeVec = Vec<AliasEntry>;

struct PrefixBucket {
    sub_len: usize,
    by_sub: AliasRangeVec,
    rest: AliasRangeVec,
}

impl PrefixBucket {
    // All entries in by_sub have at least sub_len literal bytes.
    fn device_matches(&self, source: &str, modalias: &str) -> &[AliasEntry] {
        let Some(device) = modalias.get(..self.sub_len) else {
            return &[];
        };
        let key = |(pat, _, _): &AliasEntry| &source[pat.start..pat.start + self.sub_len];
        let start = self.by_sub.partition_point(|entry| key(entry) < device);
        let entries = &self.by_sub[start..];
        let count = entries.partition_point(|entry| key(entry) == device);
        &entries[..count]
    }
}

type AliasRangeMap = HashMap<String, PrefixBucket>;

#[derive(Clone, Copy, PartialEq, Eq)]
enum LoadStatus {
    Loading,
    Loaded,
    Failed,
}

struct LoadCoordinator {
    status: Mutex<HashMap<String, LoadStatus>>,
    cv: Condvar,
    #[cfg(test)]
    in_flight: Mutex<usize>,
    #[cfg(test)]
    idle_cv: Condvar,
}

impl LoadCoordinator {
    fn new() -> Self {
        Self {
            status: Mutex::new(HashMap::new()),
            cv: Condvar::new(),
            #[cfg(test)]
            in_flight: Mutex::new(0),
            #[cfg(test)]
            idle_cv: Condvar::new(),
        }
    }

    fn begin_task(&self) {
        #[cfg(test)]
        {
            let mut guard = self.in_flight.lock().unwrap();
            *guard += 1;
        }
    }

    fn end_task(&self) {
        #[cfg(test)]
        {
            let mut guard = self.in_flight.lock().unwrap();
            *guard = guard.saturating_sub(1);
            if *guard == 0 {
                self.idle_cv.notify_all();
            }
        }
    }

    #[cfg(test)]
    fn wait_idle(&self) {
        let mut guard = self.in_flight.lock().unwrap();
        while *guard > 0 {
            guard = self.idle_cv.wait(guard).unwrap();
        }
    }
}

#[derive(Default)]
struct DepIndex {
    source: String,
    entries: HashMap<String, (Range<usize>, Vec<Range<usize>>)>,
}

impl DepIndex {
    fn parse(source: String) -> Self {
        let mut entries = HashMap::new();
        let base = source.as_ptr() as usize;
        for line in source.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let Some((mod_path, deps_str)) = trimmed.split_once(':') else {
                continue;
            };
            let mod_path = mod_path.trim();
            if mod_path.is_empty() {
                continue;
            }
            let path_start = mod_path.as_ptr() as usize - base;
            let path_range = path_start..(path_start + mod_path.len());
            let mod_name = normalize_mod_name(mod_path);
            let dep_ranges = deps_str
                .split_whitespace()
                .map(|dep| {
                    let s = dep.as_ptr() as usize - base;
                    s..(s + dep.len())
                })
                .collect();
            entries.insert(mod_name, (path_range, dep_ranges));
        }
        Self { source, entries }
    }
}

type SoftDepRanges = (Vec<Range<usize>>, Vec<Range<usize>>);

#[derive(Default)]
struct SoftDepIndex {
    source: String,
    entries: HashMap<String, SoftDepRanges>,
}

impl SoftDepIndex {
    fn parse(source: String) -> Self {
        let mut entries: HashMap<String, SoftDepRanges> = HashMap::new();
        let base = source.as_ptr() as usize;
        for line in source.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let mut tokens = trimmed.split_whitespace();
            if tokens.next() != Some("softdep") {
                continue;
            }
            let Some(target_raw) = tokens.next() else {
                continue;
            };
            let target = normalize_mod_name(target_raw);
            let entry = entries.entry(target).or_default();
            let mut mode = 0u8;
            for tok in tokens {
                match tok {
                    "pre:" => mode = 1,
                    "post:" => mode = 2,
                    _ if mode == 1 || mode == 2 => {
                        let s = tok.as_ptr() as usize - base;
                        let range = s..(s + tok.len());
                        if mode == 1 {
                            entry.0.push(range);
                        } else {
                            entry.1.push(range);
                        }
                    }
                    _ => {}
                }
            }
        }
        Self { source, entries }
    }
}

struct DepsSnapshot {
    modules_dir: PathBuf,
    deps: Arc<DepIndex>,
    softdeps: Arc<SoftDepIndex>,
    builtins: Arc<HashSet<String>>,
    blacklist: HashSet<String>,
    module_params: HashMap<String, Vec<String>>,
}

#[allow(clippy::too_many_arguments)]
fn load_module_coordinated<B: ModuleBackend>(
    name: &str,
    modules_dir: &Path,
    deps: &DepIndex,
    softdeps: &SoftDepIndex,
    builtins: &HashSet<String>,
    blacklist: &HashSet<String>,
    module_params: &HashMap<String, Vec<String>>,
    coord: &LoadCoordinator,
    backend: &B,
    visiting: &mut HashSet<String>,
    logger: Option<&Logger>,
) -> io::Result<()> {
    let norm = normalize_mod_name_cow(name);
    let norm_ref = norm.as_ref();
    if norm_ref.is_empty() || builtins.contains(norm_ref) || blacklist.contains(norm_ref) {
        return Ok(());
    }
    if visiting.contains(norm_ref) {
        return Ok(());
    }

    {
        let mut guard = coord.status.lock().unwrap();
        loop {
            match guard.get(norm_ref).copied() {
                Some(LoadStatus::Loaded) => return Ok(()),
                Some(LoadStatus::Failed) => {
                    return Err(io::Error::other(format!(
                        "module '{norm_ref}' previously failed"
                    )));
                }
                Some(LoadStatus::Loading) => {
                    guard = coord.cv.wait(guard).unwrap();
                }
                None => break,
            }
        }
    }

    let Some((path_range, dep_ranges)) = deps.entries.get(norm_ref) else {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("module '{norm_ref}' not found in modules.dep"),
        ));
    };

    let norm_owned = norm.into_owned();
    visiting.insert(norm_owned.clone());

    if let Some((pre_ranges, _)) = softdeps.entries.get(&norm_owned) {
        for pre_range in pre_ranges {
            let pre = &softdeps.source[pre_range.clone()];
            if let Err(e) = load_module_coordinated(
                pre,
                modules_dir,
                deps,
                softdeps,
                builtins,
                blacklist,
                module_params,
                coord,
                backend,
                visiting,
                logger,
            ) && let Some(l) = logger
            {
                debug_log!(l, "softdep pre '{pre}' for '{norm_owned}' skipped: {e}");
            }
        }
    }

    for dep_range in dep_ranges {
        let dep = &deps.source[dep_range.clone()];
        if let Err(e) = load_module_coordinated(
            dep,
            modules_dir,
            deps,
            softdeps,
            builtins,
            blacklist,
            module_params,
            coord,
            backend,
            visiting,
            logger,
        ) {
            visiting.remove(&norm_owned);
            return Err(e);
        }
    }

    let should_load = {
        let mut guard = coord.status.lock().unwrap();
        loop {
            match guard.get(&norm_owned).copied() {
                Some(LoadStatus::Loaded) => break Ok(false),
                Some(LoadStatus::Failed) => {
                    break Err(io::Error::other(format!(
                        "module '{norm_owned}' previously failed"
                    )));
                }
                Some(LoadStatus::Loading) => {
                    guard = coord.cv.wait(guard).unwrap();
                }
                None => {
                    guard.insert(norm_owned.clone(), LoadStatus::Loading);
                    break Ok(true);
                }
            }
        }
    };

    match should_load {
        Ok(false) => {
            visiting.remove(&norm_owned);
            return Ok(());
        }
        Err(e) => {
            visiting.remove(&norm_owned);
            return Err(e);
        }
        Ok(true) => {}
    }

    let params = module_params
        .get(&norm_owned)
        .map(|v| v.join(" "))
        .unwrap_or_default();
    let ko_path = modules_dir.join(&deps.source[path_range.clone()]);
    let res = backend.load_file(&ko_path, &params);
    visiting.remove(&norm_owned);

    {
        let mut guard = coord.status.lock().unwrap();
        match &res {
            Ok(()) => {
                guard.insert(norm_owned.clone(), LoadStatus::Loaded);
            }
            Err(_) => {
                guard.insert(norm_owned.clone(), LoadStatus::Failed);
            }
        }
        coord.cv.notify_all();
    }

    match res {
        Ok(()) => {
            if let Some(l) = logger {
                debug_log!(l, "loaded module {norm_owned}");
            }
        }
        Err(e) => {
            return Err(io::Error::new(
                e.kind(),
                format!("finit_module({}): {e}", ko_path.display()),
            ));
        }
    }

    if let Some((_, post_ranges)) = softdeps.entries.get(&norm_owned) {
        for post_range in post_ranges {
            let post = &softdeps.source[post_range.clone()];
            if let Err(e) = load_module_coordinated(
                post,
                modules_dir,
                deps,
                softdeps,
                builtins,
                blacklist,
                module_params,
                coord,
                backend,
                visiting,
                logger,
            ) && let Some(l) = logger
            {
                debug_log!(l, "softdep post '{post}' for '{norm_owned}' skipped: {e}");
            }
        }
    }

    Ok(())
}

enum LoadRequest {
    Background(String),
    Forced(mpsc::Sender<(String, io::Error)>),
}

type LoadTask = (String, LoadRequest, bool);

struct AliasIndex {
    source: String,
    by_prefix: AliasRangeMap,
    wildcard: AliasRangeVec,
    non_bus: AliasRangeVec,
}

pub struct ModuleLoader<B: ModuleBackend> {
    modules_dir: PathBuf,
    deps_loaded: bool,
    deps: Arc<DepIndex>,
    softdeps: Arc<SoftDepIndex>,
    aliases: Option<Arc<AliasIndex>>,
    seen_modaliases: HashSet<String>,
    builtins_loaded: bool,
    raw_builtins: Vec<String>,
    builtins: Arc<HashSet<String>>,
    blacklist: HashSet<String>,
    module_params: HashMap<String, Vec<String>>,
    coord: Arc<LoadCoordinator>,
    worker_tx: Option<mpsc::Sender<LoadTask>>,
    backend: B,
}

fn parse_alias_ranges(src: String) -> AliasIndex {
    let mut non_bus = Vec::new();
    let mut by_prefix: AliasRangeMap = HashMap::new();
    let mut wildcard: AliasRangeVec = Vec::new();
    let base = src.as_ptr() as usize;

    for (pattern, mod_name) in iter_modules_alias(&src) {
        let pat_start = pattern.as_ptr() as usize - base;
        let pat_range = pat_start..(pat_start + pattern.len());
        let lit_len = literal_prefix_end(pattern);
        let mod_start = mod_name.as_ptr() as usize - base;
        let mod_range = mod_start..(mod_start + mod_name.len());

        if let Some((prefix, _)) = pattern.split_once(':')
            && prefix.len() < lit_len
        {
            let bucket = if let Some(existing) = by_prefix.get_mut(prefix) {
                existing
            } else {
                by_prefix.insert(
                    prefix.to_string(),
                    PrefixBucket {
                        sub_len: sub_prefix_len_for_bus(prefix),
                        by_sub: Vec::new(),
                        rest: Vec::new(),
                    },
                );
                by_prefix.get_mut(prefix).unwrap()
            };
            if bucket.sub_len > 0
                && lit_len >= bucket.sub_len
                && pattern.is_char_boundary(bucket.sub_len)
            {
                bucket.by_sub.push((pat_range, lit_len, mod_range));
            } else {
                bucket.rest.push((pat_range, lit_len, mod_range));
            }
        } else {
            let entry = (pat_range, lit_len, mod_range);
            if !pattern.contains(':') {
                // Keep catch-all patterns in source order for explicit requests.
                non_bus.push(entry.clone());
                if lit_len == pattern.len()
                    || ["fs-", "crypto-", "block-major-", "char-major-", "net-pf-"]
                        .iter()
                        .any(|prefix| pattern.starts_with(prefix))
                {
                    continue;
                }
            }
            wildcard.push(entry);
        }
    }

    // Keep a single array per bus. Stable sorting retains source order
    // for all patterns sharing the same device key.
    for bucket in by_prefix.values_mut() {
        let len = bucket.sub_len;
        bucket
            .by_sub
            .sort_by_key(|(pat, _, _)| &src[pat.start..pat.start + len]);
    }

    AliasIndex {
        source: src,
        by_prefix,
        wildcard,
        non_bus,
    }
}

impl<B: ModuleBackend> ModuleLoader<B> {
    pub fn from_dir(
        modules_dir: PathBuf,
        builtins: impl IntoIterator<Item = String>,
        blacklist: HashSet<String>,
        module_params: HashMap<String, Vec<String>>,
        backend: B,
    ) -> Self {
        Self {
            modules_dir,
            deps_loaded: false,
            deps: Arc::new(DepIndex::default()),
            softdeps: Arc::new(SoftDepIndex::default()),
            aliases: None,
            seen_modaliases: HashSet::new(),
            builtins_loaded: false,
            raw_builtins: builtins.into_iter().collect(),
            builtins: Arc::new(HashSet::new()),
            blacklist,
            module_params,
            coord: Arc::new(LoadCoordinator::new()),
            worker_tx: None,
            backend,
        }
    }

    fn ensure_builtins_loaded(&mut self) {
        if self.builtins_loaded {
            return;
        }
        self.builtins_loaded = true;
        let mut builtins: HashSet<String> = self
            .raw_builtins
            .drain(..)
            .map(|s| normalize_mod_name(&s))
            .collect();
        if let Ok(content) = fs::read_to_string(self.modules_dir.join("modules.builtin")) {
            for line in content.lines() {
                let trimmed = line.trim();
                if !trimmed.is_empty() && !trimmed.starts_with('#') {
                    builtins.insert(normalize_mod_name(trimmed));
                }
            }
        }
        self.builtins = Arc::new(builtins);
    }

    fn ensure_deps_loaded(&mut self) {
        if self.deps_loaded {
            return;
        }
        self.deps_loaded = true;
        self.deps = Arc::new(
            fs::read_to_string(self.modules_dir.join("modules.dep"))
                .map(DepIndex::parse)
                .unwrap_or_default(),
        );
        self.softdeps = Arc::new(
            fs::read_to_string(self.modules_dir.join("modules.softdep"))
                .map(SoftDepIndex::parse)
                .unwrap_or_default(),
        );
    }

    fn ensure_aliases_loaded(&mut self) -> &AliasIndex {
        self.aliases.get_or_insert_with(|| {
            let src =
                fs::read_to_string(self.modules_dir.join("modules.alias")).unwrap_or_default();
            Arc::new(parse_alias_ranges(src))
        })
    }

    pub fn alias_bus_prefixes(&mut self) -> Option<HashSet<String>> {
        let index = self.ensure_aliases_loaded();
        let mut buses: HashSet<_> = index.by_prefix.keys().cloned().collect();
        for (range, _, _) in &index.wildcard {
            // Common acpi*:... patterns still identify a specific bus.
            if index.source[range.clone()].starts_with("acpi*:") {
                buses.insert("acpi".to_owned());
            } else {
                // Unknown wildcard prefixes may match any bus.
                return None;
            }
        }
        Some(buses)
    }

    pub fn load_module(&mut self, name: &str, logger: Option<&Logger>) -> io::Result<()> {
        let norm = normalize_mod_name_cow(name);
        if norm.is_empty() {
            return Ok(());
        }
        self.ensure_builtins_loaded();
        if self.builtins.contains(norm.as_ref()) || self.blacklist.contains(norm.as_ref()) {
            return Ok(());
        }

        self.ensure_deps_loaded();
        let mut visiting = HashSet::new();
        load_module_coordinated(
            norm.as_ref(),
            &self.modules_dir,
            &self.deps,
            &self.softdeps,
            &self.builtins,
            &self.blacklist,
            &self.module_params,
            &self.coord,
            &self.backend,
            &mut visiting,
            logger,
        )
    }

    fn match_modalias_names(&mut self, modalias: &str) -> Vec<String> {
        if !self.seen_modaliases.insert(modalias.to_string()) {
            return Vec::new();
        }
        let index = self.ensure_aliases_loaded();

        let prefix_bucket = modalias
            .split_once(':')
            .and_then(|(prefix, _)| index.by_prefix.get(prefix));

        let mut matched: Vec<String> = Vec::new();
        let alias_source = &index.source;
        let mut check_slice = |entries: &[AliasEntry]| {
            for (pat_range, lit_len, mod_range) in entries {
                let pattern = &alias_source[pat_range.clone()];
                if modalias.starts_with(&pattern[..*lit_len]) && glob_match(pattern, modalias) {
                    let mod_name = normalize_mod_name(&alias_source[mod_range.clone()]);
                    if !matched.contains(&mod_name) {
                        matched.push(mod_name);
                    }
                }
            }
        };

        if let Some(bucket) = prefix_bucket {
            check_slice(bucket.device_matches(&index.source, modalias));
            check_slice(&bucket.rest);
        }
        if modalias.contains(':') {
            check_slice(&index.wildcard);
        } else {
            check_slice(&index.non_bus);
        }
        matched
    }

    pub fn load_by_modalias(&mut self, modalias: &str, logger: Option<&Logger>) {
        let matched = self.match_modalias_names(modalias);
        for mod_name in matched {
            if let Err(e) = self.load_module(&mod_name, logger)
                && let Some(l) = logger
            {
                debug_log!(l, "modalias '{modalias}' -> '{mod_name}': {e}");
            }
        }
    }
}

impl<B: ModuleBackend + Clone + Send + Sync + 'static> ModuleLoader<B> {
    fn ensure_worker_pool(&mut self) -> &mpsc::Sender<LoadTask> {
        if let Some(ref tx) = self.worker_tx {
            return tx;
        }
        self.ensure_builtins_loaded();
        self.ensure_deps_loaded();
        let snap = Arc::new(DepsSnapshot {
            modules_dir: self.modules_dir.clone(),
            deps: Arc::clone(&self.deps),
            softdeps: Arc::clone(&self.softdeps),
            builtins: Arc::clone(&self.builtins),
            blacklist: self.blacklist.clone(),
            module_params: self.module_params.clone(),
        });
        let (tx, rx) = mpsc::channel::<LoadTask>();
        let rx = Arc::new(Mutex::new(rx));
        let workers = thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .clamp(4, 8);
        for _ in 0..workers {
            let rx_w = Arc::clone(&rx);
            let snap_w = Arc::clone(&snap);
            let coord_w = Arc::clone(&self.coord);
            let backend_w = self.backend.clone();
            thread::spawn(move || {
                let mut debug_logger: Option<Logger> = None;
                let mut visiting = HashSet::new();
                loop {
                    let msg = {
                        let guard = rx_w.lock().unwrap();
                        guard.recv()
                    };
                    let Ok((mod_name, request, debug)) = msg else {
                        break;
                    };
                    if debug && debug_logger.is_none() {
                        debug_logger = Some(Logger::new(true));
                    }
                    let log_ref = if debug { debug_logger.as_ref() } else { None };
                    visiting.clear();
                    if let Err(e) = load_module_coordinated(
                        &mod_name,
                        &snap_w.modules_dir,
                        &snap_w.deps,
                        &snap_w.softdeps,
                        &snap_w.builtins,
                        &snap_w.blacklist,
                        &snap_w.module_params,
                        &coord_w,
                        &backend_w,
                        &mut visiting,
                        log_ref,
                    ) {
                        match request {
                            LoadRequest::Forced(errors) => {
                                let _ = errors.send((mod_name, e));
                            }
                            LoadRequest::Background(tag) => {
                                if let Some(l) = log_ref {
                                    debug_log!(l, "modalias '{tag}' -> '{mod_name}': {e}");
                                }
                            }
                        }
                    }
                    coord_w.end_task();
                }
            });
        }
        self.worker_tx.insert(tx)
    }

    #[cfg_attr(not(all(feature = "net", feature = "ssh")), allow(dead_code))]
    pub fn clone_shared(&mut self) -> Self {
        self.ensure_builtins_loaded();
        self.ensure_deps_loaded();
        self.ensure_aliases_loaded();
        Self {
            modules_dir: self.modules_dir.clone(),
            deps_loaded: true,
            deps: Arc::clone(&self.deps),
            softdeps: Arc::clone(&self.softdeps),
            aliases: self.aliases.clone(),
            seen_modaliases: HashSet::new(),
            builtins_loaded: true,
            raw_builtins: Vec::new(),
            builtins: Arc::clone(&self.builtins),
            blacklist: self.blacklist.clone(),
            module_params: self.module_params.clone(),
            coord: Arc::clone(&self.coord),
            worker_tx: None,
            backend: self.backend.clone(),
        }
    }

    // A post dependency may itself be requested by another worker. In that
    // case keep the original sequential traversal, including indirect rules.
    fn has_post_dependency(&self, name: &str, seen: &mut HashSet<String>) -> bool {
        let name = normalize_mod_name_cow(name);
        if !seen.insert(name.to_string()) {
            return false;
        }
        if let Some((pre, post)) = self.softdeps.entries.get(name.as_ref())
            && (!post.is_empty()
                || pre
                    .iter()
                    .any(|r| self.has_post_dependency(&self.softdeps.source[r.clone()], seen)))
        {
            return true;
        }
        self.deps
            .entries
            .get(name.as_ref())
            .is_some_and(|(_, deps)| {
                deps.iter()
                    .any(|r| self.has_post_dependency(&self.deps.source[r.clone()], seen))
            })
    }

    pub fn force_load(&mut self, names: &[String], logger: &Logger) {
        let warn = |name: &str, e: io::Error| {
            logger.warn(&format!("force-load module '{name}' failed: {e}"))
        };
        let mut seen = HashSet::new();
        if names.len() > 1 {
            self.ensure_deps_loaded();
        }
        if names.len() < 2
            || (!self.softdeps.entries.is_empty()
                && names
                    .iter()
                    .any(|name| self.has_post_dependency(name, &mut seen)))
        {
            for name in names {
                if let Err(e) = self.load_module(name, Some(logger)) {
                    warn(name, e);
                }
            }
            return;
        }
        // Each job owns a sender until all of its hard and soft dependencies finish.
        // Closing the error channel is the barrier before proceeding with boot.
        let (errors, failures) = mpsc::channel();
        let tx = self.ensure_worker_pool().clone();
        for name in names {
            self.coord.begin_task();
            if tx
                .send((
                    name.clone(),
                    LoadRequest::Forced(errors.clone()),
                    logger.is_debug(),
                ))
                .is_err()
            {
                self.coord.end_task();
                if let Err(e) = self.load_module(name, Some(logger)) {
                    warn(name, e);
                }
            }
        }
        drop(errors);
        for (name, e) in failures {
            warn(&name, e);
        }
    }

    pub fn preload_module_async(&mut self, name: &str, logger: Option<&Logger>) {
        self.ensure_builtins_loaded();
        let norm = normalize_mod_name_cow(name);
        if norm.is_empty()
            || self.builtins.contains(norm.as_ref())
            || self.blacklist.contains(norm.as_ref())
        {
            return;
        }
        let already_handled = {
            let guard = self.coord.status.lock().unwrap();
            matches!(
                guard.get(norm.as_ref()),
                Some(LoadStatus::Loaded | LoadStatus::Loading | LoadStatus::Failed)
            )
        };
        if already_handled {
            return;
        }
        let norm_owned = norm.into_owned();
        let debug = logger.is_some_and(Logger::is_debug);
        let modalias_tag = format!("preload:{norm_owned}");
        let tx = self.ensure_worker_pool().clone();
        self.coord.begin_task();
        if tx
            .send((norm_owned, LoadRequest::Background(modalias_tag), debug))
            .is_err()
        {
            self.coord.end_task();
        }
    }

    pub fn load_by_modalias_async(&mut self, modalias: &str, logger: Option<&Logger>) {
        let matched = self.match_modalias_names(modalias);
        if matched.is_empty() {
            return;
        }
        self.ensure_builtins_loaded();
        let debug = logger.is_some_and(Logger::is_debug);

        let mut pending = Vec::new();
        {
            let guard = self.coord.status.lock().unwrap();
            for mod_name in matched {
                let norm = normalize_mod_name_cow(&mod_name);
                let norm_ref = norm.as_ref();
                if norm_ref.is_empty()
                    || self.builtins.contains(norm_ref)
                    || self.blacklist.contains(norm_ref)
                    || matches!(
                        guard.get(norm_ref),
                        Some(LoadStatus::Loaded | LoadStatus::Loading | LoadStatus::Failed)
                    )
                {
                    continue;
                }
                pending.push(norm.into_owned());
            }
        }
        if pending.is_empty() {
            return;
        }

        let tx = self.ensure_worker_pool().clone();
        let modalias_owned = modalias.to_string();
        for mod_name in pending {
            self.coord.begin_task();
            if tx
                .send((
                    mod_name,
                    LoadRequest::Background(modalias_owned.clone()),
                    debug,
                ))
                .is_err()
            {
                self.coord.end_task();
            }
        }
    }

    #[cfg(test)]
    pub fn wait_idle(&self) {
        self.coord.wait_idle();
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
            ["ext4-fs".to_string()],
            HashSet::new(),
            HashMap::new(),
            MockBackend::new(),
        );
        assert!(!loader.builtins_loaded);

        // Built-in module must normalize builtins lazily without loading modules.dep or modules.alias.
        loader.load_module("ext4_fs", None).unwrap();
        assert!(loader.builtins_loaded);
        assert!(!loader.deps_loaded);
        assert!(loader.aliases.is_none());

        // Prefix-indexed lookup + duplicate suppression on repeated modalias.
        loader.load_by_modalias("pci:v00001AF4d00001001sv00001AF4", None);
        let index = loader.aliases.as_ref().unwrap();
        assert!(loader.deps_loaded);
        assert!(index.by_prefix.contains_key("pci"));
        assert!(index.by_prefix.contains_key("usb"));
        assert_eq!(index.wildcard.len(), 1);
        assert_eq!(index.non_bus.len(), 1);
        assert_eq!(loader.alias_bus_prefixes(), None);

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

    #[test]
    fn ambiguous_globs_preserve_explicit_alias_order_and_allow_all_buses() {
        let dir = setup_temp_moddir("catchall");
        fs::write(
            dir.join("modules.alias"),
            "alias fs-ext4 ext4\nalias * fallback\n",
        )
        .unwrap();
        let mut loader = ModuleLoader::from_dir(
            dir.clone(),
            Vec::new(),
            HashSet::new(),
            HashMap::new(),
            KernelBackend,
        );
        assert_eq!(loader.alias_bus_prefixes(), None);
        assert_eq!(loader.match_modalias_names("fs-ext4"), ["ext4", "fallback"]);
        assert_eq!(loader.match_modalias_names("pci:v1234"), ["fallback"]);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn coldplug_filters_non_bus_aliases_and_shares_index() {
        let dir = setup_temp_moddir("coldplug_filters");
        fs::write(dir.join("modules.alias"),
            "alias virtio:d* virtio_blk\nalias acpi*:IFX0102:* tpm\nalias fs-ext4 ext4\nalias crypto-aes* aes\nalias aes aes\nalias block-major-9-* md_mod\n").unwrap();
        let mut loader = ModuleLoader::from_dir(
            dir.clone(),
            Vec::new(),
            HashSet::new(),
            HashMap::new(),
            KernelBackend,
        );
        assert_eq!(
            loader.alias_bus_prefixes(),
            Some(HashSet::from(["virtio".into(), "acpi".into()]))
        );
        assert_eq!(loader.match_modalias_names("fs-ext4"), ["ext4"]);
        assert_eq!(loader.match_modalias_names("acpi:IFX0102:00"), ["tpm"]);
        let mut clone = loader.clone_shared();
        assert!(Arc::ptr_eq(
            loader.aliases.as_ref().unwrap(),
            clone.aliases.as_ref().unwrap()
        ));
        assert_eq!(clone.match_modalias_names("fs-ext4"), ["ext4"]);
        assert_eq!(clone.match_modalias_names("block-major-9-0"), ["md_mod"]);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn device_index_keeps_equal_keys_in_order_and_checks_broader_patterns_last() {
        let dir = setup_temp_moddir("alias_order");
        fs::write(
            dir.join("modules.alias"),
            "alias usb:v1234* generic\n\
             alias usb:v1234p5678* first\n\
             alias usb:v9999p9999* later\n\
             alias usb:v1234p5678d01* second\n\
             alias usb:v0000p0000* earlier\n\
             alias usb:v1234p5678d02* wrong_revision\n\
             alias usb:v1234p5678* first\n",
        )
        .unwrap();
        let mut loader = ModuleLoader::from_dir(
            dir.clone(),
            Vec::new(),
            HashSet::new(),
            HashMap::new(),
            KernelBackend,
        );
        assert_eq!(
            loader.match_modalias_names("usb:v1234p5678d0100"),
            ["first", "second", "generic"]
        );
        assert_eq!(loader.match_modalias_names("usb:v1234p5679"), ["generic"]);
        assert_eq!(loader.match_modalias_names("usb:v1234"), ["generic"]);
        assert_eq!(loader.match_modalias_names("usb:v0000p0000"), ["earlier"]);
        assert_eq!(loader.match_modalias_names("usb:v9999p9999"), ["later"]);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn loads_modules_builtin_file_lazily_and_matches_pci_usb_subbuckets() {
        let dir = setup_temp_moddir("builtins_subbucket");
        fs::write(
            dir.join("modules.dep"),
            "kernel/virtio_blk.ko:\nkernel/usb_storage.ko:\nkernel/builtin_xfs.ko:\n",
        )
        .unwrap();
        fs::write(
            dir.join("modules.alias"),
            "alias pci:v00001AF4d00001001* virtio_blk\nalias usb:v1D6Bp0002* usb_storage\n",
        )
        .unwrap();
        fs::write(dir.join("modules.builtin"), "builtin-xfs\n").unwrap();

        let mut loader = ModuleLoader::from_dir(
            dir.clone(),
            Vec::<String>::new(),
            HashSet::new(),
            HashMap::new(),
            MockBackend::new(),
        );
        loader.load_module("builtin_xfs", None).unwrap();
        assert!(!loader.deps_loaded);

        loader.load_by_modalias("pci:v00001AF4d00001001sv00000000", None);
        loader.load_by_modalias("usb:v1D6Bp0002d0600", None);

        let calls = loader.backend.calls.borrow();
        let loaded_paths: Vec<String> = calls
            .iter()
            .map(|(p, _)| p.file_name().unwrap().to_string_lossy().to_string())
            .collect();
        assert_eq!(loaded_paths, vec!["virtio_blk.ko", "usb_storage.ko"]);

        let _ = fs::remove_dir_all(&dir);
    }

    #[derive(Clone)]
    struct ConcurrentMockBackend {
        barrier: Arc<std::sync::Barrier>,
        calls: Arc<Mutex<Vec<String>>>,
    }

    impl ModuleBackend for ConcurrentMockBackend {
        fn load_file(&self, path: &Path, _params: &str) -> io::Result<()> {
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            if name == "mod_a.ko" || name == "mod_b.ko" {
                // Both independent modules must reach load_file concurrently before either returns.
                self.barrier.wait();
            }
            self.calls.lock().unwrap().push(name);
            Ok(())
        }
    }

    #[test]
    fn loads_independent_modaliases_concurrently_while_respecting_shared_deps() {
        check_parallel_module_load(false);
    }

    #[test]
    fn force_load_preserves_indirect_softdep_order() {
        let dir = setup_temp_moddir("forced_post");
        fs::write(
            dir.join("modules.dep"),
            "top.ko: base.ko\nbase.ko:\nafter.ko:\n",
        )
        .unwrap();
        fs::write(dir.join("modules.softdep"), "softdep base post: after\n").unwrap();
        let backend = ConcurrentMockBackend {
            barrier: Arc::new(std::sync::Barrier::new(1)),
            calls: Arc::new(Mutex::new(Vec::new())),
        };
        let mut loader = ModuleLoader::from_dir(
            dir.clone(),
            Vec::<String>::new(),
            HashSet::new(),
            HashMap::new(),
            backend.clone(),
        );
        loader.force_load(&["top".into(), "after".into()], &Logger::new(false));
        assert_eq!(
            *backend.calls.lock().unwrap(),
            ["base.ko", "after.ko", "top.ko"]
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn force_load_waits_for_independent_modules_and_shared_dependencies() {
        check_parallel_module_load(true);
    }

    fn check_parallel_module_load(forced: bool) {
        let dir = setup_temp_moddir(if forced {
            "parallel_force"
        } else {
            "parallel_modalias"
        });
        fs::write(
            dir.join("modules.dep"),
            "\
kernel/shared_dep.ko:
kernel/mod_a.ko: kernel/shared_dep.ko
kernel/mod_b.ko: kernel/shared_dep.ko
",
        )
        .unwrap();
        fs::write(
            dir.join("modules.alias"),
            "\
alias pci:v00001111* mod_a
alias pci:v00002222* mod_b
",
        )
        .unwrap();

        let backend = ConcurrentMockBackend {
            barrier: Arc::new(std::sync::Barrier::new(2)),
            calls: Arc::new(Mutex::new(Vec::new())),
        };
        let mut loader = ModuleLoader::from_dir(
            dir.clone(),
            Vec::<String>::new(),
            HashSet::new(),
            HashMap::new(),
            backend.clone(),
        );

        if forced {
            loader.force_load(&["mod_a".into(), "mod_b".into()], &Logger::new(false));
        } else {
            loader.load_by_modalias_async("pci:v00001111d00000001", None);
            loader.load_by_modalias_async("pci:v00002222d00000002", None);
            loader.wait_idle();
        }

        let calls = backend.calls.lock().unwrap();
        assert_eq!(
            calls
                .iter()
                .filter(|n| n.as_str() == "shared_dep.ko")
                .count(),
            1
        );
        let shared_idx = calls.iter().position(|n| n == "shared_dep.ko").unwrap();
        let a_idx = calls.iter().position(|n| n == "mod_a.ko").unwrap();
        let b_idx = calls.iter().position(|n| n == "mod_b.ko").unwrap();
        assert!(shared_idx < a_idx && shared_idx < b_idx);

        let _ = fs::remove_dir_all(&dir);
    }
}
