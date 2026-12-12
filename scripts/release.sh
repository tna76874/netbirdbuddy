#!/bin/sh
# Version manager behind `make version`, `make release` and `make push`.
#
#   release.sh status                     current version, tags, what is unpushed
#   release.sh release [VERSION|BUMP]     set the version (or keep it), test, commit, tag
#   release.sh push                       push the branch and the release tag of HEAD
#
# VERSION is X.Y.Z, BUMP is patch, minor or major. Without either, the version in Cargo.toml
# is tagged as it is (first release). Every step checks before it changes anything and asks
# before it commits, tags or pushes; YES=1 answers yes, SKIP_TESTS=1 skips `make test`.
set -eu

BRANCH=main
REMOTE=origin
MAKE=${MAKE:-make}

die() { printf '\033[31m✗ %s\033[0m\n' "$*" >&2; exit 1; }
ok() { printf '\033[32m✓\033[0m %s\n' "$*"; }
info() { printf '  %s\n' "$*"; }
warn() { printf '\033[33m! %s\033[0m\n' "$*"; }

confirm() {
	[ "${YES:-}" = 1 ] && return 0
	[ -t 0 ] || die "no terminal to ask: run again with YES=1 if you mean it"
	printf '\033[1m? %s [y/N] \033[0m' "$1"
	read -r a || a=
	case $a in j | J | y | Y | ja | yes) return 0 ;; esac
	die "aborted, nothing changed"
}

cd "$(dirname "$0")/.."
command -v git >/dev/null || die "git is missing"
git rev-parse --git-dir >/dev/null 2>&1 || die "not a git repository"

cargo_version() { sed -n '/^\[package\]/,/^\[/s/^version = "\(.*\)"/\1/p' Cargo.toml | head -n1; }

valid() { printf '%s\n' "$1" | grep -Eq '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'; }

# a > b ?
newer() {
	old_ifs=$IFS
	IFS=.
	# shellcheck disable=SC2086
	set -- $1 $2
	IFS=$old_ifs
	[ "$1" -ne "$4" ] && { [ "$1" -gt "$4" ]; return; }
	[ "$2" -ne "$5" ] && { [ "$2" -gt "$5" ]; return; }
	[ "$3" -gt "$6" ]
}

bump() {
	old_ifs=$IFS
	IFS=.
	# shellcheck disable=SC2086
	set -- $1 "$2"
	IFS=$old_ifs
	case $4 in
	patch) echo "$1.$2.$(($3 + 1))" ;;
	minor) echo "$1.$(($2 + 1)).0" ;;
	major) echo "$(($1 + 1)).0.0" ;;
	*) die "BUMP=$4? use patch, minor or major" ;;
	esac
}

latest_tag() { git tag -l 'v[0-9]*.[0-9]*.[0-9]*' --sort=-v:refname | head -n1; }

fetch() {
	if git fetch -q --tags "$REMOTE" 2>/dev/null; then
		ok "fetched $REMOTE"
	else
		warn "$REMOTE not reachable: comparison with GitHub skipped"
	fi
}

checks() {
	[ "$(git symbolic-ref --short -q HEAD || true)" = "$BRANCH" ] ||
		die "not on branch $BRANCH (git switch $BRANCH)"
	[ -z "$(git status --porcelain)" ] ||
		die "uncommitted changes – commit or discard them first:
$(git status --short)"
	if git rev-parse -q --verify "refs/remotes/$REMOTE/$BRANCH" >/dev/null; then
		git merge-base --is-ancestor "$REMOTE/$BRANCH" HEAD ||
			die "$REMOTE/$BRANCH has commits missing here (git pull --rebase)"
	fi
	ok "on $BRANCH, clean, not behind $REMOTE"
}

set_version() {
	v=$1
	tmp=$(mktemp)
	awk -v v="$v" '
		/^\[/ { pkg = ($0 == "[package]") }
		pkg && !done && /^version = "/ { print "version = \"" v "\""; done = 1; next }
		{ print }' Cargo.toml >"$tmp" && cat "$tmp" >Cargo.toml
	awk -v v="$v" '
		/^name = "netbirdbuddy"$/ { hit = 1; print; next }
		hit && /^version = "/ { print "version = \"" v "\""; hit = 0; next }
		{ hit = 0; print }' Cargo.lock >"$tmp" && cat "$tmp" >Cargo.lock
	rm -f "$tmp"
	[ "$(cargo_version)" = "$v" ] || die "could not set the version in Cargo.toml"
	grep -A1 '^name = "netbirdbuddy"$' Cargo.lock | grep -q "^version = \"$v\"$" ||
		die "could not set the version in Cargo.lock"
}

undo() {
	git checkout -q -- Cargo.toml Cargo.lock 2>/dev/null || true
	warn "Cargo.toml/Cargo.lock restored, nothing committed"
}

status() {
	fetch
	cur=$(cargo_version)
	last=$(latest_tag)
	echo "version (Cargo.toml):  $cur"
	echo "latest tag:            ${last:-–}"
	if git rev-parse -q --verify "refs/tags/v$cur" >/dev/null; then
		echo "tag v$cur:             tagged"
	else
		echo "tag v$cur:             not tagged yet  →  make release"
	fi
	if git rev-parse -q --verify "refs/remotes/$REMOTE/$BRANCH" >/dev/null; then
		n=$(git rev-list --count "$REMOTE/$BRANCH..HEAD")
		echo "unpushed commits:      $n"
	else
		echo "unpushed commits:      $BRANCH is not on $REMOTE yet"
	fi
	unpushed=""
	for t in $(git tag -l 'v[0-9]*'); do
		git ls-remote --exit-code --tags "$REMOTE" "refs/tags/$t" >/dev/null 2>&1 || unpushed="$unpushed $t"
	done
	echo "tags not on $REMOTE:   ${unpushed:- –}"
	echo
	echo "make release                          tag the version in Cargo.toml as it is"
	echo "make release BUMP=patch|minor|major   or   make release VERSION=X.Y.Z"
	echo "make push                             branch + release tag to $REMOTE"
}

release() {
	arg=${1:-}
	fetch
	checks
	cur=$(cargo_version)
	valid "$cur" || die "version in Cargo.toml is not X.Y.Z: $cur"
	case $arg in
	"") new=$cur ;;
	patch | minor | major) new=$(bump "$cur" "$arg") ;;
	*)
		arg=${arg#v}
		valid "$arg" || die "VERSION=$arg? expected X.Y.Z, e.g. 1.2.3 (or BUMP=patch)"
		new=$arg
		;;
	esac
	tag=v$new
	git rev-parse -q --verify "refs/tags/$tag" >/dev/null && die "tag $tag exists already"
	git ls-remote --exit-code --tags "$REMOTE" "refs/tags/$tag" >/dev/null 2>&1 &&
		die "tag $tag exists already on $REMOTE"
	last=$(latest_tag)
	if [ -n "$last" ]; then
		newer "$new" "${last#v}" || die "$tag is not newer than the latest tag $last"
	fi
	if [ "$new" != "$cur" ] && ! newer "$new" "$cur"; then
		die "$new is not newer than $cur in Cargo.toml"
	fi

	echo
	if [ "$new" = "$cur" ]; then
		echo "release $tag: version stays $cur, tag only"
	else
		echo "release $tag: version $cur → $new (commit \"release $tag\")"
	fi
	echo "commits since ${last:-the start}:"
	log=$(git log --oneline ${last:+"$last.."}HEAD)
	if [ -n "$log" ]; then
		printf '%s\n' "$log" | sed 's/^/  /' | head -n 30
	else
		warn "no new commits since $last – this release would only change the version"
	fi
	echo
	confirm "create release $tag?"

	if [ "$new" != "$cur" ]; then
		set_version "$new"
		ok "version $new in Cargo.toml and Cargo.lock"
	fi
	if [ "${SKIP_TESTS:-}" = 1 ]; then
		warn "tests skipped (SKIP_TESTS=1)"
	else
		info "make test …"
		$MAKE --no-print-directory test || { undo; die "tests failed – no release"; }
		ok "tests passed"
		[ -z "$(git status --porcelain -- . ':!Cargo.toml' ':!Cargo.lock')" ] ||
			{ undo; die "make test changed files – check them"; }
	fi
	if [ "$new" != "$cur" ]; then
		git commit -q -m "release $tag" -- Cargo.toml Cargo.lock
		ok "Commit release $tag"
	fi
	git tag -a "$tag" -m "netbirdbuddy $new"
	ok "Tag $tag"
	echo
	if [ "${PUSH:-}" = 1 ]; then
		push
	else
		echo "not pushed yet. next:  make push"
		if [ "$new" = "$cur" ]; then
			echo "undo (before pushing):  git tag -d $tag"
		else
			echo "undo (before pushing):  git tag -d $tag && git reset --hard HEAD~1"
		fi
	fi
}

push() {
	fetch
	checks
	tag=$(git tag --points-at HEAD -l 'v[0-9]*.[0-9]*.[0-9]*' | head -n1)
	if [ -n "$tag" ]; then
		[ "$tag" = "v$(cargo_version)" ] ||
			die "tag $tag does not match version $(cargo_version) in Cargo.toml"
		echo "push: $BRANCH + tag $tag to $REMOTE → GitHub builds release $tag"
	else
		echo "push: only $BRANCH to $REMOTE (HEAD has no release tag)"
	fi
	confirm "push now?"
	git push "$REMOTE" "$BRANCH" || die "pushing $BRANCH failed"
	ok "$BRANCH pushed"
	if [ -n "$tag" ]; then
		git push "$REMOTE" "refs/tags/$tag" || die "pushing $tag failed – run make push again"
		ok "$tag pushed – release build: https://github.com/tna76874/netbirdbuddy/actions"
	fi
}

case ${1:-status} in
status) status ;;
release) release "${2:-}" ;;
push) push ;;
*) die "unknown: $1 (status, release, push)" ;;
esac
