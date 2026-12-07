package main

import (
	"context"
	"fmt"
	"net/url"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

var gitRefPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,159}$`)

func gitSource(repository, ref string) (string, string, error) {
	repository, ref = strings.TrimSpace(repository), strings.TrimSpace(ref)
	source, err := url.Parse(repository)
	if err != nil || len(repository) > 2048 || source.Scheme != "https" || source.User != nil ||
		source.Host != source.Hostname() || source.Path == "" || source.Path == "/" ||
		source.ForceQuery || strings.ContainsAny(repository, "?#") {
		return "", "", fmt.Errorf("укажите HTTPS-адрес публичного Git-репозитория")
	}
	if _, err := domain(source.Hostname()); err != nil {
		return "", "", fmt.Errorf("укажите полное доменное имя Git-репозитория")
	}
	if ref != "" && !gitRefPattern.MatchString(ref) {
		return "", "", fmt.Errorf("укажите допустимое имя ветки или тега")
	}
	return repository, ref, nil
}

func deployGit(s site, repository, ref string) (string, error) {
	if _, err := exec.LookPath("git"); err != nil {
		return "", fmt.Errorf("установите пакет git на VPS")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute+15*time.Second)
	defer cancel()
	output, err := run(ctx, "timeout", []string{"--kill-after=5s", "4m", "runuser", "-u", s.Owner(), "--", "/usr/bin/env", "-i",
		"PATH=/usr/bin:/bin", "HOME=/nonexistent", "GIT_CONFIG_NOSYSTEM=1", "GIT_TERMINAL_PROMPT=0",
		"/bin/bash", "-c", gitDeployScript, "webpanel-git", sitePath(s), repository, ref}, nil, nil)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(output)), nil
}

const gitDeployScript = `
set -euo pipefail
umask 022
cd -- "$1"
state=.webpanel-git
target=git
previous=
if [[ -e "$target" || -L "$target" ]]; then
    if [[ ! -L "$target" ]]; then
        echo "Каталог www/git уже занят" >&2
        exit 1
    fi
    previous=$(readlink -- "$target")
    if [[ ! "$previous" =~ ^\.webpanel-git/release\.[a-zA-Z0-9]{12}$ ]]; then
        echo "Ссылка www/git уже используется" >&2
        exit 1
    fi
fi
if [[ -L "$state" ]]; then
    echo "Каталог .webpanel-git должен быть обычным каталогом" >&2
    exit 1
fi
mkdir -p -- "$state"

workspace=$(mktemp -d -- "$state/stage.XXXXXXXXXXXX")
release=
published=
cleanup() {
    rm -rf -- "$workspace"
    if [[ -n "$release" && -z "$published" && "$(readlink -- "$target" || true)" != "$release" ]]; then
        rm -rf -- "$release"
    fi
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

branch=()
if [[ -n "$3" ]]; then
    git check-ref-format "refs/heads/$3"
    branch=(--branch "$3")
fi
git -c protocol.allow=never -c protocol.https.allow=always -c http.followRedirects=false \
    clone --quiet --bare --depth 1 "${branch[@]}" -- "$2" "$workspace/repo"
commit=$(git --git-dir="$workspace/repo" rev-parse HEAD)
release=$(mktemp -d -- "$state/release.XXXXXXXXXXXX")
chmod 0755 -- "$release"
git --git-dir="$workspace/repo" archive "$commit" | tar -x -C "$release" --no-same-permissions
if [[ -n "$(find "$release" -type l -print -quit)" ]]; then
    echo "В Git-репозитории обнаружены символические ссылки" >&2
    exit 1
fi

if [[ -z "$previous" ]]; then
    ln -sT -- "$release" "$target"
else
    if [[ "$(readlink -- "$target")" != "$previous" ]]; then
        echo "Ссылка www/git изменилась во время деплоя" >&2
        exit 1
    fi
    ln -s -- "$release" "$workspace/link"
    mv -Tf -- "$workspace/link" "$target"
fi
published=yes
find "$state" -mindepth 1 -maxdepth 1 -type d -name 'release.????????????' -mmin +1440 \
    ! -path "$release" ! -path "$previous" -exec rm -rf -- {} + || true
printf '%s\n' "$commit"
`
