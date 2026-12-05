#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: ./scripts/release.sh <version|patch|minor|major> [OPTIONS]

Bumps [workspace.package].version in Cargo.toml, updates Cargo.lock,
runs formatting/check verification, commits, creates an annotated vX.Y.Z tag,
and pushes the branch and tag to origin to trigger .github/workflows/release.yml.

Arguments:
  <version|patch|minor|major>
      Either a bump keyword (patch, minor, major) or an explicit 3-part SemVer
      version (with or without a leading 'v', e.g. 0.2.0 or v0.2.0-rc.1).

Options:
  --dry-run       Show what would happen without modifying files or git refs
  --no-push       Commit and tag locally, but do not push to origin
  --allow-branch  Allow releasing from a branch other than master or main
  -h, --help      Show this help message and exit
EOF
}

die() {
  echo "error: $*" >&2
  exit 1
}

SEMVER_RE='^([0-9]+)\.([0-9]+)\.([0-9]+)(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$'

target_arg=""
dry_run=false
no_push=false
allow_branch=false

while [[ $# -gt 0 ]]; do
  case "$1" in
    -h|--help)
      usage
      exit 0
      ;;
    --dry-run)
      dry_run=true
      ;;
    --no-push)
      no_push=true
      ;;
    --allow-branch)
      allow_branch=true
      ;;
    -*)
      die "unknown option: $1 (see --help)"
      ;;
    *)
      if [[ -n "$target_arg" ]]; then
        die "unexpected extra argument: $1 (see --help)"
      fi
      target_arg="$1"
      ;;
  esac
  shift
done

if [[ -z "$target_arg" ]]; then
  usage >&2
  exit 1
fi

repo_root="$(git rev-parse --show-toplevel 2>/dev/null)" || die "must be run inside a git repository"
cd "$repo_root"

[[ -f Cargo.toml ]] || die "Cargo.toml not found in $repo_root"

# Read version only from the [workspace.package] table.
current_version="$(
  awk '
    /^\[/ { in_ws_pkg = ($0 ~ /^\[workspace\.package\][[:space:]]*$/) }
    in_ws_pkg && /^version[[:space:]]*=/ {
      if (match($0, /"[^"]+"/)) {
        print substr($0, RSTART + 1, RLENGTH - 2)
        exit
      }
    }
  ' Cargo.toml
)"

[[ -n "$current_version" ]] || die "could not find [workspace.package].version in Cargo.toml"
[[ "$current_version" =~ $SEMVER_RE ]] || die "current Cargo.toml version '$current_version' is not valid SemVer"

cur_major="${BASH_REMATCH[1]}"
cur_minor="${BASH_REMATCH[2]}"
cur_patch="${BASH_REMATCH[3]}"

case "$target_arg" in
  major)
    new_version="$((cur_major + 1)).0.0"
    ;;
  minor)
    new_version="${cur_major}.$((cur_minor + 1)).0"
    ;;
  patch)
    new_version="${cur_major}.${cur_minor}.$((cur_patch + 1))"
    ;;
  *)
    candidate="${target_arg#v}"
    if [[ ! "$candidate" =~ $SEMVER_RE ]]; then
      die "invalid version '$target_arg': Cargo requires 3-part SemVer MAJOR.MINOR.PATCH (e.g. 0.2.0 or v0.2.0)"
    fi
    new_version="$candidate"
    ;;
esac

if [[ "$new_version" == "$current_version" ]]; then
  die "target version ($new_version) is already the current version"
fi

tag="v${new_version}"

branch="$(git symbolic-ref --short HEAD 2>/dev/null || true)"
[[ -n "$branch" ]] || die "detached HEAD is not supported; check out master or main (or pass --allow-branch on a branch)"

if [[ "$allow_branch" == false && "$branch" != "master" && "$branch" != "main" ]]; then
  die "releases must run from 'master' or 'main' (currently on '$branch'; pass --allow-branch to override)"
fi

if [[ -n "$(git status --porcelain)" ]]; then
  if [[ "$dry_run" == true ]]; then
    echo "warning: working tree has uncommitted changes (allowed in --dry-run mode)" >&2
  else
    die "working tree is not clean; commit or stash changes before releasing"
  fi
fi

if git rev-parse -q --verify "refs/tags/${tag}" >/dev/null; then
  die "local tag '${tag}' already exists"
fi

if [[ "$dry_run" == false && "$no_push" == false ]]; then
  remote_tag="$(git ls-remote --tags origin "refs/tags/${tag}")"
  if [[ -n "$remote_tag" ]]; then
    die "remote tag '${tag}' already exists on origin"
  fi
fi

if [[ "$dry_run" == true ]]; then
  cat <<EOF
[dry-run] Release plan:
  Branch:          $branch
  Current version: $current_version
  New version:     $new_version
  Git tag:         $tag

Actions that would be performed:
  1. Update [workspace.package].version to "$new_version" in Cargo.toml
  2. Refresh Cargo.lock via: cargo metadata --format-version 1 >/dev/null
  3. Verify via:
       cargo fmt --all -- --check
       cargo check --workspace --locked
  4. Commit Cargo.toml and Cargo.lock with message: "chore: release ${tag}"
  5. Create annotated tag: git tag -a "${tag}" -m "${tag}"
EOF
  if [[ "$no_push" == true ]]; then
    echo "  6. Skip pushing (--no-push)"
  else
    echo "  6. Push branch and tag: git push origin \"$branch\" \"${tag}\""
  fi
  exit 0
fi

echo "Releasing $current_version -> $new_version ($tag) on branch '$branch'..."

tmp_toml="$(mktemp "${TMPDIR:-/tmp}/Cargo.toml.XXXXXX")"
trap 'rm -f "$tmp_toml"' EXIT

awk -v new_ver="$new_version" '
  BEGIN { in_ws_pkg = 0; replaced = 0 }
  /^\[/ { in_ws_pkg = ($0 ~ /^\[workspace\.package\][[:space:]]*$/) }
  in_ws_pkg && !replaced && /^version[[:space:]]*=/ {
    sub(/"[^"]+"/, "\"" new_ver "\"")
    replaced = 1
  }
  { print }
  END {
    if (!replaced) {
      exit 1
    }
  }
' Cargo.toml > "$tmp_toml" || die "failed to update [workspace.package].version in Cargo.toml"

mv "$tmp_toml" Cargo.toml

echo "Refreshing Cargo.lock..."
cargo metadata --format-version 1 >/dev/null

echo "Running pre-release checks..."
cargo fmt --all -- --check
cargo check --workspace --locked

echo "Committing Cargo.toml and Cargo.lock..."
git add Cargo.toml Cargo.lock
git commit -m "chore: release ${tag}"

echo "Creating annotated tag ${tag}..."
git tag -a "${tag}" -m "${tag}"

if [[ "$no_push" == true ]]; then
  echo "Created commit and tag ${tag} locally (--no-push set). Push when ready with:"
  echo "  git push origin \"$branch\" \"${tag}\""
else
  echo "Pushing ${branch} and ${tag} to origin..."
  git push origin "$branch" "${tag}"
  echo "Done! GitHub Actions release workflow will trigger for ${tag}."
fi
