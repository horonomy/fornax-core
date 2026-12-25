//! Thin, synchronous, in-process git query layer (FORNX-302).
//!
//! Exists as a standalone crate — not folded into `fornax-adapter-claude` or
//! any other adapter — because of two real workspace constraints:
//!
//! 1. `crates/fornax-daemon/tests/adversarial_daemon_input.rs::
//!    subprocess_surface_is_still_zero_in_production_code` (FORNX-238)
//!    asserts a zero subprocess-spawn surface across every production module
//!    in this workspace, which rules out shelling out to a `git` binary.
//! 2. `docs/contributing/adding-an-adapter.md`'s "Allowed core dependencies"
//!    restricts adapter crates to depending on `fornax-types` only, which
//!    rules out an in-process git library living directly inside an adapter
//!    crate.
//!
//! This crate depends on [`gix`] — a pure-Rust, in-process reimplementation
//! of git (the gitoxide project), not a wrapper around `libgit2` (no FFI to
//! a system library) and not a wrapper around the `git` binary (no
//! subprocess). It exposes a small, synchronous, adapter-callable interface;
//! adapters depend on this crate in addition to `fornax-types` — see
//! `docs/contributing/adding-an-adapter.md`'s narrowly-scoped amendment for
//! this exact exception.
//!
//! No network access, no subprocess spawn, no blocking beyond local disk
//! I/O — safe to call from the local critical path
//! (`docs/adr/0001-architecture-invariants.md`'s "no cloud dependency on the
//! local critical path").

use std::path::{Path, PathBuf};

/// The real, host-observed state of a git working tree at the moment this
/// was queried — independent of anything a coding agent claimed happened.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WorkingTreeStatus {
    /// `false` when `repo_path` (or any of its ancestors) is not inside a
    /// git working tree at all — a clean, non-error outcome, not folded into
    /// [`VcsError`].
    pub is_repo: bool,
    /// `HEAD`'s commit SHA, as a lowercase hex string. `None` for a real
    /// repository that has no commits yet (an "unborn" `HEAD`) — also not an
    /// error.
    pub head_commit: Option<String>,
    /// The working tree's root directory (`None` for a bare repository, or
    /// when [`Self::is_repo`] is `false`). Kept so a caller holding an
    /// absolute claimed path can resolve it against [`Self::dirty_paths`]
    /// via [`Self::is_absolute_path_dirty`] without independently
    /// re-discovering the repo root.
    pub work_dir: Option<PathBuf>,
    /// Paths (repo-root-relative, `/`-separated per git's own convention)
    /// that differ between `HEAD`'s tree, the index, and the working tree,
    /// or that are untracked — i.e. every path this git implementation's
    /// own status walk considers not clean, the same set
    /// `git status --ignored=no` would report. Empty when the working tree
    /// is clean.
    pub dirty_paths: Vec<String>,
}

impl WorkingTreeStatus {
    fn not_a_repo() -> Self {
        Self {
            is_repo: false,
            head_commit: None,
            work_dir: None,
            dirty_paths: Vec::new(),
        }
    }

    /// True when `path` (given relative to the queried repo root, using `/`
    /// separators — git's own convention, independent of host path
    /// separator) appears among [`Self::dirty_paths`].
    pub fn is_path_dirty(&self, path: &str) -> bool {
        self.dirty_paths.iter().any(|p| p == path)
    }

    /// Resolve an absolute (or otherwise host-path-shaped) `path` against
    /// [`Self::work_dir`] and report whether the result appears in
    /// [`Self::dirty_paths`]. Returns `None` when there is no known working
    /// directory to resolve against ([`Self::is_repo`] is `false`, the repo
    /// is bare) or `path` does not lie inside it — a caller with no
    /// meaningful yes/no answer, not a `false`.
    pub fn is_absolute_path_dirty(&self, path: &Path) -> Option<bool> {
        let work_dir = self.work_dir.as_deref()?;
        let rel = path.strip_prefix(work_dir).ok()?;
        let rel_str = rel.to_str()?.replace(std::path::MAIN_SEPARATOR, "/");
        Some(self.is_path_dirty(&rel_str))
    }
}

/// Everything that can go wrong querying working-tree state, distinct from
/// the honest, non-error "not a repo" / "no commits yet" outcomes above.
#[derive(Debug, thiserror::Error)]
pub enum VcsError {
    /// Discovery found *something* at or above `repo_path` that looks like a
    /// git directory but could not be opened as a valid repository (e.g. a
    /// corrupt `.git`) — distinct from [`WorkingTreeStatus::is_repo`] being
    /// `false`, which means no git directory was found at all.
    #[error("failed to open git repository: {0}")]
    Open(String),
    /// Repository opened successfully, but the status/tree query itself
    /// failed (e.g. an unreadable object database).
    #[error("failed to query git working-tree status: {0}")]
    Status(String),
}

/// Decide what a [`gix::discover`] failure means: `None` for the honest
/// "searched and found no git repository" outcome (the caller reports
/// `is_repo: false`), `Some` for a real query failure.
///
/// This is the distinction [`VcsError::Open`] documents, and it used to be
/// drawn by matching `gix::discover::upwards::Error`'s variants. gix 0.88
/// removed that enum in favor of `gix_error`'s erased classification model,
/// which draws the same line in all but one place:
///
/// * a permission-denied directory on the search path classifies
///   `Io(PermissionDenied)`,
/// * a `.git` that was found but could not be opened (an unparseable config,
///   an unsupported `core.repositoryformatversion`) classifies `Corruption`
///   and `Validation`,
///
/// so neither is mistaken for "found nothing". The exception is a
/// `start_dir` that does not exist at all: gix 0.87 reported that as
/// `InaccessibleDirectory` and this crate treated it as a real failure, but
/// gix 0.88 classifies it `NotFound` — indistinguishable from a completed
/// search that found no repository. It is therefore decided here, before the
/// class is consulted at all; `start_dir`'s own existence is a more direct
/// question than any classification of the error, and asking it keeps this
/// crate's contract stable across that upstream change.
fn classify_discover_failure(start_dir: &Path, err: &gix::Error) -> Option<VcsError> {
    if !start_dir.is_dir() {
        return Some(VcsError::Open(format!(
            "{} is not an accessible directory to search from: {err}",
            start_dir.display()
        )));
    }
    if err.classify().is_not_found() {
        None
    } else {
        Some(VcsError::Open(err.to_string()))
    }
}

/// Query `repo_path`'s working-tree status: whether it is (or is inside) a
/// git repository, its `HEAD` commit, and every path considered dirty
/// (uncommitted, unstaged, or untracked) by this git implementation's own
/// status walk.
///
/// Synchronous and local-only: no network access, no subprocess spawn, no
/// long-lived state. Searches upward from `repo_path` for a `.git`
/// directory, matching `git status`'s own behavior when run from a
/// subdirectory of a working tree.
pub fn working_tree_status(repo_path: &Path) -> Result<WorkingTreeStatus, VcsError> {
    // Only a search that genuinely found nothing means "not a repo" — a
    // permission-denied directory on the search path, a non-existent
    // `repo_path`, or a `.git` that was found but could not be opened are all
    // real query failures and must not be silently folded into
    // `is_repo: false`. See `classify_discover_failure`.
    let repo = match gix::discover(repo_path) {
        Ok(repo) => repo,
        Err(e) => match classify_discover_failure(repo_path, &e) {
            Some(failure) => return Err(failure),
            None => return Ok(WorkingTreeStatus::not_a_repo()),
        },
    };

    // An unborn `HEAD` (a real repository with zero commits) is a legitimate
    // state, not a failure — reported as `head_commit: None`, matching
    // `WorkingTreeStatus::head_commit`'s documented contract.
    let head_commit = repo.head_id().ok().map(|id| id.to_string());
    let work_dir = repo.workdir().map(Path::to_path_buf);

    let dirty_paths = collect_dirty_paths(&repo)?;

    Ok(WorkingTreeStatus {
        is_repo: true,
        head_commit,
        work_dir,
        dirty_paths,
    })
}

fn collect_dirty_paths(repo: &gix::Repository) -> Result<Vec<String>, VcsError> {
    let status = repo
        .status(gix::progress::Discard)
        .map_err(|e| VcsError::Status(e.to_string()))?;
    let iter = status
        .into_iter(Vec::new())
        .map_err(|e| VcsError::Status(e.to_string()))?;

    let mut paths = Vec::new();
    for item in iter {
        let item = item.map_err(|e| VcsError::Status(e.to_string()))?;
        paths.push(item.location().to_string());
    }
    Ok(paths)
}

/// Real, host-observed status of exactly one path within a git working
/// tree, at the moment this was queried — independent of anything a coding
/// agent claimed happened.
///
/// Unlike [`working_tree_status`], which walks the *entire* working tree,
/// this restricts the underlying git status walk to `claimed_path` alone
/// via a pathspec. That distinction is not cosmetic: a full-repository
/// dirwalk (untracked-file scan included) run synchronously on every single
/// Edit/Write/MultiEdit — which is exactly when
/// `fornax-adapter-claude`'s `ClaudeGitWorkingTreeSensor` calls this — would
/// be a real, avoidable cost in a working tree with a large `node_modules`/
/// `target`/`.venv`, and that sensor only ever needs one path's answer. This
/// is the entry point it actually calls.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PathStatus {
    /// `false` when `claimed_path` (or any of its ancestors) is not inside a
    /// git working tree at all.
    pub is_repo: bool,
    /// `HEAD`'s commit SHA, as a lowercase hex string. `None` for a real
    /// repository with no commits yet (an "unborn" `HEAD`).
    pub head_commit: Option<String>,
    /// `true` when git's status walk, restricted to `claimed_path`, reports
    /// it as uncommitted, unstaged, or untracked. Says nothing about
    /// whether `claimed_path` exists on disk at all (that's
    /// `ClaudeFileWriteConfirmedSensor`'s job) — a path that was never
    /// written and a path that is committed and unmodified both report
    /// `false` here, and so does a gitignored path (matching
    /// `git status --ignored=no`'s own default): this field answers "does
    /// git's status walk have anything pending for this path", not "is this
    /// path clean" in every sense that word could mean.
    pub is_dirty: bool,
}

impl PathStatus {
    fn not_a_repo() -> Self {
        Self {
            is_repo: false,
            head_commit: None,
            is_dirty: false,
        }
    }
}

/// Query whether `claimed_path` is dirty in its git working tree, restricted
/// to that one path (see [`PathStatus`] for why this is a separate, cheaper
/// entry point from [`working_tree_status`]).
///
/// Synchronous and local-only: no network access, no subprocess spawn.
/// Searches upward from `claimed_path`'s parent directory for a `.git`
/// directory, matching `git status`'s own behavior when run from a
/// subdirectory of a working tree.
pub fn path_status(claimed_path: &Path) -> Result<PathStatus, VcsError> {
    // `Path::parent()` returns `Some("")` for a bare relative filename
    // (e.g. `"claimed.txt"`), not `None` — `gix::discover("")` would then
    // resolve against an empty path rather than the current directory, so
    // that case is folded into the `"."` fallback too, not just a missing
    // parent.
    let start_dir = claimed_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    let repo = match gix::discover(start_dir) {
        Ok(repo) => repo,
        Err(e) => match classify_discover_failure(start_dir, &e) {
            Some(failure) => return Err(failure),
            None => return Ok(PathStatus::not_a_repo()),
        },
    };

    let head_commit = repo.head_id().ok().map(|id| id.to_string());

    let work_dir = repo.workdir().ok_or_else(|| {
        VcsError::Status("repository has no working directory (bare repo)".to_string())
    })?;
    let rel = claimed_path.strip_prefix(work_dir).map_err(|_| {
        VcsError::Status(format!(
            "{} is not inside the discovered repo's working directory {}",
            claimed_path.display(),
            work_dir.display()
        ))
    })?;
    let rel_str = rel
        .to_str()
        .ok_or_else(|| VcsError::Status(format!("{} is not valid UTF-8", claimed_path.display())))?
        .replace(std::path::MAIN_SEPARATOR, "/");

    let status = repo
        .status(gix::progress::Discard)
        .map_err(|e| VcsError::Status(e.to_string()))?;
    // Restricting the iterator to this one pathspec is what keeps the
    // underlying walk proportional to `claimed_path` rather than the whole
    // working tree — see this function's doc.
    let iter = status
        .into_iter(vec![gix::bstr::BString::from(rel_str)])
        .map_err(|e| VcsError::Status(e.to_string()))?;

    // The pathspec already restricts results to `claimed_path`; any item at
    // all (checking just the first is enough) means git considers it
    // changed.
    let is_dirty = match iter.into_iter().next() {
        Some(item) => {
            item.map_err(|e| VcsError::Status(e.to_string()))?;
            true
        }
        None => false,
    };

    Ok(PathStatus {
        is_repo: true,
        head_commit,
        is_dirty,
    })
}

/// Upper bound on commits visited while deciding whether a commit is new since
/// a baseline (FORNX-501). A walk that would exceed it is an error, never a
/// guess: the caller treats the commit as unattested.
pub const MAX_NEW_COMMIT_WALK: usize = 20_000;

/// What [`resolve_new_commit`] decided about one claimed commit prefix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommitResolution {
    /// The prefix names exactly one object, it is a commit, it is reachable
    /// from `HEAD`, and it is not reachable from the baseline commit.
    NewSinceBaseline { full_sha: String },
    /// A commit exists but is not (reachable from `HEAD` and unreachable from
    /// the baseline): pre-existing history, a side branch, or an abandoned one.
    NotNewSinceBaseline,
    /// No object in the repository has this prefix.
    NotFound,
    /// More than one object (of any kind) shares this prefix.
    Ambiguous,
    /// Exactly one object matched, but it is not a commit.
    NotACommit,
}

/// Open the repository whose working directory is exactly `root`: no upward
/// discovery, no system or user git configuration, bare repositories refused.
/// `root` is an operator-configured acquisition root, never an agent path.
fn open_exact(root: &Path) -> Result<gix::Repository, VcsError> {
    let repo = gix::open_opts(root, gix::open::Options::isolated())
        .map_err(|e| VcsError::Open(e.to_string()))?;
    let work_dir = repo
        .workdir()
        .ok_or_else(|| VcsError::Open(format!("{} is a bare repository", root.display())))?;
    let same = match (work_dir.canonicalize(), root.canonicalize()) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    };
    if !same {
        return Err(VcsError::Open(format!(
            "{} is not the working directory of the repository opened there",
            root.display()
        )));
    }
    Ok(repo)
}

/// `HEAD`'s full commit SHA for the repository rooted exactly at `root`:
/// `Ok(None)` only for a real unborn `HEAD` (a repository with no commits).
/// Any other failure to read `HEAD` is an error, never folded into `None`,
/// because a caller records the result as a session baseline and an absent
/// baseline would make every commit look new.
pub fn head_commit_exact(root: &Path) -> Result<Option<String>, VcsError> {
    let repo = open_exact(root)?;
    let head = repo
        .head()
        .map_err(|e| VcsError::Status(format!("failed to read HEAD: {e}")))?;
    match head.id() {
        Some(id) => Ok(Some(id.to_string())),
        None if head.is_unborn() => Ok(None),
        None => Err(VcsError::Status(
            "HEAD does not resolve to a commit".to_string(),
        )),
    }
}

/// Decide whether `claimed` (a 7-40 character hex prefix) names a commit that
/// is reachable from the current `HEAD` of the repository rooted exactly at
/// `root` and NOT reachable from `baseline` (`None`: the repository had no
/// commits at baseline, so every commit reachable from `HEAD` is new).
///
/// The prefix is resolved against the object database, never as a ref name,
/// and an ambiguous prefix (any object kind) is refused. `baseline` must name a
/// commit that still exists; a missing baseline is an error, not "no baseline".
/// In-process `gix` only: no subprocess, no network.
pub fn resolve_new_commit(
    root: &Path,
    claimed: &str,
    baseline: Option<&str>,
) -> Result<CommitResolution, VcsError> {
    let claimed = claimed.to_ascii_lowercase();
    if !(7..=40).contains(&claimed.len()) || !claimed.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(VcsError::Status(format!(
            "claimed commit is not a 7-40 character hex prefix ({} characters)",
            claimed.chars().count()
        )));
    }
    let repo = open_exact(root)?;

    let id = if claimed.len() == 40 {
        let id = gix::ObjectId::from_hex(claimed.as_bytes())
            .map_err(|e| VcsError::Status(e.to_string()))?;
        if !repo.has_object(id) {
            return Ok(CommitResolution::NotFound);
        }
        id
    } else {
        let prefix =
            gix::hash::Prefix::from_hex(&claimed).map_err(|e| VcsError::Status(e.to_string()))?;
        match repo
            .objects
            .lookup_prefix(prefix, None)
            .map_err(|e| VcsError::Status(e.to_string()))?
        {
            None => return Ok(CommitResolution::NotFound),
            Some(Err(())) => return Ok(CommitResolution::Ambiguous),
            Some(Ok(id)) => id,
        }
    };
    // Header only: a prefix naming a huge blob is not read into memory.
    let header = repo
        .find_header(id)
        .map_err(|e| VcsError::Status(e.to_string()))?;
    if header.kind() != gix::object::Kind::Commit {
        return Ok(CommitResolution::NotACommit);
    }

    let head = repo
        .head()
        .map_err(|e| VcsError::Status(format!("failed to read HEAD: {e}")))?;
    let Some(head_id) = head.id() else {
        return if head.is_unborn() {
            Ok(CommitResolution::NotNewSinceBaseline)
        } else {
            Err(VcsError::Status(
                "HEAD does not resolve to a commit".to_string(),
            ))
        };
    };

    let mut walk = repo.rev_walk([head_id.detach()]);
    if let Some(baseline) = baseline {
        let baseline = gix::ObjectId::from_hex(baseline.as_bytes())
            .map_err(|e| VcsError::Status(format!("invalid baseline commit: {e}")))?;
        repo.find_commit(baseline)
            .map_err(|e| VcsError::Status(format!("baseline commit is unreadable: {e}")))?;
        walk = walk.with_hidden([baseline]);
    }
    let walk = walk
        .all()
        .map_err(|e| VcsError::Status(format!("failed to start history walk: {e}")))?;
    for (visited, info) in walk.enumerate() {
        if visited >= MAX_NEW_COMMIT_WALK {
            return Err(VcsError::Status(format!(
                "history walk exceeded {MAX_NEW_COMMIT_WALK} commits"
            )));
        }
        let info = info.map_err(|e| VcsError::Status(format!("history walk failed: {e}")))?;
        if info.id == id {
            return Ok(CommitResolution::NewSinceBaseline {
                full_sha: id.to_string(),
            });
        }
    }
    Ok(CommitResolution::NotNewSinceBaseline)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir() -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!("fornax-vcs-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&path).expect("create temp dir");
        path
    }

    #[test]
    fn reports_not_a_repo_for_a_plain_directory() {
        let dir = temp_dir();
        let status = working_tree_status(&dir).expect("query should not error");
        std::fs::remove_dir_all(&dir).ok();

        assert!(!status.is_repo);
        assert_eq!(status.head_commit, None);
        assert!(status.dirty_paths.is_empty());
    }

    #[test]
    fn reports_a_freshly_initialized_repo_as_a_clean_unborn_repo() {
        let dir = temp_dir();
        gix::init(&dir).expect("gix::init");

        let status = working_tree_status(&dir).expect("query should not error");
        std::fs::remove_dir_all(&dir).ok();

        assert!(status.is_repo);
        assert_eq!(status.head_commit, None);
        assert!(status.dirty_paths.is_empty());
    }

    #[test]
    fn reports_an_untracked_file_as_dirty() {
        let dir = temp_dir();
        gix::init(&dir).expect("gix::init");
        let file = dir.join("claimed.txt");
        std::fs::write(&file, "hello\n").expect("write file");

        let status = working_tree_status(&dir).expect("query should not error");
        std::fs::remove_dir_all(&dir).ok();

        assert!(status.is_repo);
        assert!(status.is_path_dirty("claimed.txt"));
        assert_eq!(
            status.is_absolute_path_dirty(&file),
            Some(true),
            "an absolute path under work_dir must resolve the same as its relative form"
        );
        assert_eq!(
            status.is_absolute_path_dirty(Path::new("/definitely/outside/repo.txt")),
            None,
            "a path outside work_dir has no meaningful dirty/clean answer"
        );
    }

    /// Writes a `[user]` section into `repo_dir/.git/config` and re-opens
    /// the repository so `gix`'s author/committer lookup resolves it.
    ///
    /// Earlier this set the process-wide `GIT_AUTHOR_*`/`GIT_COMMITTER_*`
    /// env vars instead. `std::env::set_var`/`var` mutate/read global
    /// process state that is not synchronized against other threads, and
    /// `cargo test` runs tests concurrently by default — a thread could
    /// call `repo.commit(..)` (which reads those env vars once, caching
    /// the result for the `gix::Repository` instance) in the brief window
    /// where another thread's `set_var` call was still in flight,
    /// intermittently observing an empty value and failing with
    /// `AuthorMissing` (seen in CI, not locally, exactly the profile of
    /// this race). Writing identity into this test's own repo-local
    /// config file instead touches no shared state, so it can't race.
    fn test_repo_with_identity(repo_dir: &Path) -> gix::Repository {
        let config_path = repo_dir.join(".git").join("config");
        let mut config = std::fs::read_to_string(&config_path).unwrap_or_default();
        config.push_str("\n[user]\n\tname = Fornax Test\n\temail = fornax-test@example.invalid\n");
        std::fs::write(&config_path, config).expect("write git config");
        gix::open(repo_dir).expect("re-open repo with identity config")
    }

    /// Writes `content` as a single-file commit named `filename` at the
    /// root of the repo at `repo_dir` — object database only, via `gix`'s
    /// own write/commit APIs (no `git` CLI, matching FORNX-238's
    /// zero-subprocess invariant). Returns the tree and commit IDs so
    /// callers can build a matching index (see
    /// `commit_and_index_single_file` for the fully-synced variant).
    fn commit_single_file(
        repo_dir: &Path,
        filename: &str,
        content: &[u8],
    ) -> (gix::ObjectId, gix::ObjectId) {
        let repo = test_repo_with_identity(repo_dir);
        let blob_id = repo.write_blob(content).expect("write blob").detach();
        let tree = gix::objs::Tree {
            entries: vec![gix::objs::tree::Entry {
                mode: gix::objs::tree::EntryKind::Blob.into(),
                filename: filename.into(),
                oid: blob_id,
            }],
        };
        let tree_id = repo.write_object(&tree).expect("write tree").detach();
        let commit_id = repo
            .commit(
                "HEAD",
                "initial commit",
                tree_id,
                std::iter::empty::<gix::ObjectId>(),
            )
            .expect("commit")
            .detach();
        (tree_id, commit_id)
    }

    /// Like `commit_single_file`, but also writes the working-tree file and
    /// persists a real `.git/index` built from the committed tree, so the
    /// resulting repository is genuinely clean end-to-end: `HEAD`'s tree,
    /// the index, and the working tree all agree — the real "committed and
    /// unmodified" case, distinct from an empty/unborn repo (which is
    /// trivially "clean" only because there is nothing to compare).
    fn commit_and_index_single_file(
        repo: &gix::Repository,
        repo_dir: &Path,
        filename: &str,
        content: &[u8],
    ) -> gix::ObjectId {
        std::fs::write(repo_dir.join(filename), content).expect("write working-tree file");
        let (tree_id, commit_id) = commit_single_file(repo_dir, filename, content);

        let index_state = gix::index::State::from_tree(&tree_id, &repo.objects, Default::default())
            .expect("build index state from tree");
        let mut index_file =
            gix::index::File::from_state(index_state, repo.git_dir().join("index"));
        index_file
            .write(gix::index::write::Options::default())
            .expect("persist index");

        commit_id
    }

    #[test]
    fn reports_head_commit_after_a_real_commit() {
        let dir = temp_dir();
        gix::init(&dir).expect("gix::init");
        let (_tree_id, commit_id) = commit_single_file(&dir, "claimed.txt", b"hello\n");

        let status = working_tree_status(&dir).expect("query should not error");
        std::fs::remove_dir_all(&dir).ok();

        assert_eq!(
            status.head_commit.as_deref(),
            Some(commit_id.to_string().as_str())
        );
    }

    #[test]
    fn reports_open_failure_for_a_path_discovery_cannot_even_access() {
        // A path that does not exist as a directory at all (as opposed to a
        // real, existing, non-repo directory — see
        // `reports_not_a_repo_for_a_plain_directory` above) is a genuine
        // access failure during discovery, not "searched and found no
        // repository" — must surface as `VcsError::Open`, not be folded
        // into `is_repo: false`.
        let bogus = std::env::temp_dir().join(format!(
            "fornax-vcs-test-does-not-exist-{}",
            uuid::Uuid::new_v4()
        ));

        let result = working_tree_status(&bogus);

        assert!(matches!(result, Err(VcsError::Open(_))), "{result:?}");
    }

    /// Writes a real repository, then corrupts its config so the upwards
    /// search still finds the `.git` directory but opening it fails — the
    /// exact case [`VcsError::Open`]'s own documentation describes ("found
    /// *something* ... but could not be opened as a valid repository"), which
    /// is distinct from every other failure shape the tests below cover.
    fn repo_with_an_unopenable_git_dir() -> std::path::PathBuf {
        let dir = temp_dir();
        gix::init(&dir).expect("gix::init");
        std::fs::write(dir.join(".git/config"), b"[[[not a valid config header\n")
            .expect("corrupt the repository config");
        dir
    }

    #[test]
    fn reports_open_failure_for_a_discovered_repository_that_cannot_be_opened() {
        // The half of `VcsError::Open`'s contract that had no test at all.
        // It is also the half that pins `classify_discover_failure`: an open
        // failure classifies `Corruption`/`Validation` rather than
        // `NotFound`, and mapping every discovery error to `not_a_repo()`
        // would report a corrupt repository as "no repository here".
        let dir = repo_with_an_unopenable_git_dir();

        let result = working_tree_status(&dir);
        std::fs::remove_dir_all(&dir).ok();

        assert!(matches!(result, Err(VcsError::Open(_))), "{result:?}");
    }

    #[test]
    fn reports_not_a_repo_when_a_dot_git_exists_but_is_not_a_valid_git_directory() {
        // The other side of that boundary, so the pair brackets it: a `.git`
        // that is present but structurally not a git directory is rejected
        // *during* the upwards search, which then completes having found no
        // repository. That is a genuine `is_repo: false`, not an open
        // failure — the same answer this crate gave before gix 0.88, kept
        // asserted so the two cases can never collapse into one another.
        let dir = temp_dir();
        std::fs::create_dir_all(dir.join(".git")).expect("create an empty .git directory");

        let status = working_tree_status(&dir).expect("query should not error");
        std::fs::remove_dir_all(&dir).ok();

        assert!(!status.is_repo);
        assert_eq!(status.head_commit, None);
        assert!(status.dirty_paths.is_empty());
    }

    // --- path_status ---------------------------------------------------

    #[test]
    fn path_status_reports_not_a_repo_outside_any_git_repo() {
        let dir = temp_dir();
        let file = dir.join("claimed.txt");
        std::fs::write(&file, "hello\n").expect("write file");

        let status = path_status(&file).expect("query should not error");
        std::fs::remove_dir_all(&dir).ok();

        assert!(!status.is_repo);
        assert!(!status.is_dirty);
    }

    #[test]
    fn path_status_reports_an_untracked_claimed_file_as_dirty() {
        let dir = temp_dir();
        gix::init(&dir).expect("gix::init");
        let file = dir.join("claimed.txt");
        std::fs::write(&file, "hello\n").expect("write file");

        let status = path_status(&file).expect("query should not error");
        std::fs::remove_dir_all(&dir).ok();

        assert!(status.is_repo);
        assert!(status.is_dirty);
    }

    /// The real "clean" case per the task brief: the claimed file is
    /// committed, its index entry matches, and the working-tree copy is
    /// byte-identical — not merely "a repo with nothing in it yet".
    #[test]
    fn path_status_reports_a_committed_unmodified_file_as_clean() {
        let dir = temp_dir();
        let repo = gix::init(&dir).expect("gix::init");
        commit_and_index_single_file(&repo, &dir, "claimed.txt", b"hello\n");
        let file = dir.join("claimed.txt");

        let status = path_status(&file).expect("query should not error");
        std::fs::remove_dir_all(&dir).ok();

        assert!(status.is_repo);
        assert!(status.head_commit.is_some());
        assert!(
            !status.is_dirty,
            "a committed file whose working-tree copy is unmodified must not read as dirty"
        );
    }

    /// A genuinely just-modified tracked file (committed once, then
    /// overwritten on disk without a new commit) must read as dirty — the
    /// positive counterpart to the clean case above, both built from the
    /// same committed-and-indexed starting point.
    #[test]
    fn path_status_reports_a_modified_tracked_file_as_dirty() {
        let dir = temp_dir();
        let repo = gix::init(&dir).expect("gix::init");
        commit_and_index_single_file(&repo, &dir, "claimed.txt", b"hello\n");
        let file = dir.join("claimed.txt");
        std::fs::write(&file, "changed\n").expect("modify working-tree file");

        let status = path_status(&file).expect("query should not error");
        std::fs::remove_dir_all(&dir).ok();

        assert!(status.is_dirty);
    }

    /// Documents an honest boundary of `is_dirty`, rather than leaving it
    /// implicit: a gitignored path that was genuinely just written reports
    /// `false` here too, the same as a real clean file — `git
    /// status --ignored=no`'s own default behavior, which this sensor
    /// inherits rather than overrides. Callers must not read `is_dirty:
    /// false` as "this path is clean" in every sense; see `PathStatus::
    /// is_dirty`'s doc.
    #[test]
    fn path_status_does_not_flag_a_gitignored_file_as_dirty() {
        let dir = temp_dir();
        gix::init(&dir).expect("gix::init");
        std::fs::write(dir.join(".gitignore"), "ignored.txt\n").expect("write .gitignore");
        let file = dir.join("ignored.txt");
        std::fs::write(&file, "hello\n").expect("write ignored file");

        let status = path_status(&file).expect("query should not error");
        std::fs::remove_dir_all(&dir).ok();

        assert!(status.is_repo);
        assert!(!status.is_dirty);
    }

    // `path_status` is the second, independent `gix::discover` call site, and
    // every failure-shape test above exercises only the first. These two give
    // it the same bracket, so a regression confined to one call site cannot
    // hide behind the other's coverage.

    #[test]
    fn path_status_reports_open_failure_for_a_repository_that_cannot_be_opened() {
        let dir = repo_with_an_unopenable_git_dir();
        let file = dir.join("claimed.txt");
        std::fs::write(&file, "hello\n").expect("write file");

        let result = path_status(&file);
        std::fs::remove_dir_all(&dir).ok();

        assert!(matches!(result, Err(VcsError::Open(_))), "{result:?}");
    }

    #[test]
    fn path_status_reports_open_failure_when_the_search_cannot_even_start() {
        // The claimed path's parent does not exist, so there is no directory
        // to search upward from — a real failure, not "searched and found no
        // repository". gix 0.88 reports this with the same `NotFound` class
        // as a completed, empty search, which is why
        // `classify_discover_failure` decides it before consulting the class.
        let bogus_dir = std::env::temp_dir().join(format!(
            "fornax-vcs-test-does-not-exist-{}",
            uuid::Uuid::new_v4()
        ));

        let result = path_status(&bogus_dir.join("claimed.txt"));

        assert!(matches!(result, Err(VcsError::Open(_))), "{result:?}");
    }

    // -----------------------------------------------------------------
    // FORNX-501: head_commit_exact / resolve_new_commit.
    // -----------------------------------------------------------------

    /// One commit with `parents`, written to `reference` (object database
    /// and ref only, no `git` CLI).
    fn commit_with_parents(
        repo: &gix::Repository,
        reference: &str,
        content: &[u8],
        parents: Vec<gix::ObjectId>,
    ) -> gix::ObjectId {
        let blob_id = repo.write_blob(content).expect("write blob").detach();
        let tree = gix::objs::Tree {
            entries: vec![gix::objs::tree::Entry {
                mode: gix::objs::tree::EntryKind::Blob.into(),
                filename: "f.txt".into(),
                oid: blob_id,
            }],
        };
        let tree_id = repo.write_object(&tree).expect("write tree").detach();
        repo.commit(
            reference,
            std::str::from_utf8(content).expect("utf8 message"),
            tree_id,
            parents,
        )
        .expect("commit")
        .detach()
    }

    fn repo_with_baseline(dir: &Path) -> (gix::Repository, gix::ObjectId) {
        gix::init(dir).expect("gix::init");
        let repo = test_repo_with_identity(dir);
        let c0 = commit_with_parents(&repo, "HEAD", b"c0", vec![]);
        (repo, c0)
    }

    #[test]
    fn head_commit_exact_is_none_only_for_an_unborn_head() {
        let dir = temp_dir();
        gix::init(&dir).expect("gix::init");
        assert_eq!(
            head_commit_exact(&dir).expect("unborn is not an error"),
            None
        );
        let repo = test_repo_with_identity(&dir);
        let c0 = commit_with_parents(&repo, "HEAD", b"c0", vec![]);
        assert_eq!(head_commit_exact(&dir).unwrap(), Some(c0.to_string()));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn exact_open_never_discovers_upward_or_accepts_a_non_repo() {
        let dir = temp_dir();
        let (_repo, c0) = repo_with_baseline(&dir);
        let sub = dir.join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        assert!(
            head_commit_exact(&sub).is_err(),
            "a subdirectory is not a root"
        );
        assert!(resolve_new_commit(&sub, &c0.to_string(), None).is_err());
        let plain = temp_dir();
        assert!(head_commit_exact(&plain).is_err());
        std::fs::remove_dir_all(&dir).ok();
        std::fs::remove_dir_all(&plain).ok();
    }

    #[test]
    fn a_commit_made_after_the_baseline_is_new_by_prefix_full_sha_and_case() {
        let dir = temp_dir();
        let (repo, c0) = repo_with_baseline(&dir);
        let c1 = commit_with_parents(&repo, "HEAD", b"c1", vec![c0]);
        let base = c0.to_string();
        let full = c1.to_string();
        for claimed in [
            full[..7].to_string(),
            full[..12].to_string(),
            full.clone(),
            full.to_uppercase(),
        ] {
            assert_eq!(
                resolve_new_commit(&dir, &claimed, Some(&base)).unwrap(),
                CommitResolution::NewSinceBaseline {
                    full_sha: full.clone()
                },
                "{claimed}"
            );
        }
        // A later commit does not unmake the earlier one.
        commit_with_parents(&repo, "HEAD", b"c2", vec![c1]);
        assert_eq!(
            resolve_new_commit(&dir, &full[..7], Some(&base)).unwrap(),
            CommitResolution::NewSinceBaseline { full_sha: full }
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn the_baseline_and_its_history_are_not_new() {
        let dir = temp_dir();
        let (repo, c0) = repo_with_baseline(&dir);
        let c1 = commit_with_parents(&repo, "HEAD", b"c1", vec![c0]);
        let baseline = c1.to_string();
        commit_with_parents(&repo, "HEAD", b"c2", vec![c1]);
        for old in [c0, c1] {
            assert_eq!(
                resolve_new_commit(&dir, &old.to_string()[..7], Some(&baseline)).unwrap(),
                CommitResolution::NotNewSinceBaseline
            );
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn no_baseline_means_every_reachable_commit_is_new() {
        let dir = temp_dir();
        let (_repo, c0) = repo_with_baseline(&dir);
        assert_eq!(
            resolve_new_commit(&dir, &c0.to_string()[..8], None).unwrap(),
            CommitResolution::NewSinceBaseline {
                full_sha: c0.to_string()
            }
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_side_branch_commit_is_not_reachable_from_head() {
        let dir = temp_dir();
        let (repo, c0) = repo_with_baseline(&dir);
        let side = commit_with_parents(&repo, "refs/heads/side", b"side", vec![c0]);
        commit_with_parents(&repo, "HEAD", b"c1", vec![c0]);
        assert_eq!(
            resolve_new_commit(&dir, &side.to_string()[..7], Some(&c0.to_string())).unwrap(),
            CommitResolution::NotNewSinceBaseline
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn unknown_non_commit_and_malformed_inputs_never_resolve_as_new() {
        let dir = temp_dir();
        let (repo, c0) = repo_with_baseline(&dir);
        commit_with_parents(&repo, "HEAD", b"c1", vec![c0]);
        let base = c0.to_string();
        assert_eq!(
            resolve_new_commit(&dir, "deadbee", Some(&base)).unwrap(),
            CommitResolution::NotFound
        );
        let blob = repo
            .write_blob(b"just a blob")
            .unwrap()
            .detach()
            .to_string();
        assert_eq!(
            resolve_new_commit(&dir, &blob, Some(&base)).unwrap(),
            CommitResolution::NotACommit
        );
        for bad in ["", "abc123", "zzzzzzz", &"a".repeat(41), "main", "HEAD~1"] {
            assert!(resolve_new_commit(&dir, bad, Some(&base)).is_err(), "{bad}");
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_prefix_shared_by_two_objects_is_ambiguous_and_never_new() {
        let dir = temp_dir();
        let (repo, c0) = repo_with_baseline(&dir);
        let c1 = commit_with_parents(&repo, "HEAD", b"c1", vec![c0]);
        let hex = c1.to_string();
        // A second loose object whose id shares the commit's first 7 hex digits.
        let twin = format!("{}{}", &hex[2..7], "0".repeat(33));
        assert_ne!(twin, hex[2..], "fixture must name a different object");
        std::fs::write(dir.join(".git/objects").join(&hex[..2]).join(&twin), b"x").unwrap();
        assert_eq!(
            resolve_new_commit(&dir, &hex[..7], Some(&c0.to_string())).unwrap(),
            CommitResolution::Ambiguous
        );
        // The full id is not ambiguous and still resolves.
        assert_eq!(
            resolve_new_commit(&dir, &hex, Some(&c0.to_string())).unwrap(),
            CommitResolution::NewSinceBaseline { full_sha: hex }
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_missing_or_malformed_baseline_is_an_error_not_no_baseline() {
        let dir = temp_dir();
        let (repo, c0) = repo_with_baseline(&dir);
        let c1 = commit_with_parents(&repo, "HEAD", b"c1", vec![c0]);
        let claimed = &c1.to_string()[..7];
        let absent = "0123456789abcdef0123456789abcdef01234567";
        assert!(resolve_new_commit(&dir, claimed, Some(absent)).is_err());
        assert!(resolve_new_commit(&dir, claimed, Some("not-a-sha")).is_err());
        std::fs::remove_dir_all(&dir).ok();
    }
}
