package main

import (
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

func TestMigrateSiteDirectory(t *testing.T) {
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		t.Skip("requires root on Linux")
	}
	owner, err := user.Lookup("nobody")
	if err != nil {
		t.Fatal(err)
	}
	uid, err := strconv.Atoi(owner.Uid)
	if err != nil || uid <= 0 {
		t.Fatalf("invalid UID for nobody: %q", owner.Uid)
	}
	root := t.TempDir()
	chroot := filepath.Join(root, owner.Username)
	s := site{User: owner.Username, Domain: "example.test", Enabled: true}
	directory := filepath.Join(chroot, s.Domain)
	www := filepath.Join(directory, "www")
	if err := os.MkdirAll(www, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(directory, 0751|os.ModeSetgid); err != nil {
		t.Fatal(err)
	}
	stat := func(path string) string {
		t.Helper()
		output, err := command("stat", []string{"-c", "%u:%g:%a", "--", path}, nil)
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(output))
	}
	directoryBefore, chrootBefore, wwwBefore := stat(directory), stat(chroot), stat(www)
	applyErr := errors.New("configuration reload failed")
	if err := migrateSiteDirectory(root, s, func(site, func() error) error { return applyErr }); !errors.Is(err, applyErr) {
		t.Fatalf("expected configuration error, got %v", err)
	}
	if got := stat(directory); got != directoryBefore {
		t.Fatalf("changed ownership after configuration failure: %s", got)
	}
	if err := migrateSiteDirectory(root, s, func(_ site, commit func() error) error {
		if got := stat(directory); got != directoryBefore {
			t.Fatalf("ownership changed before applying configuration: %s", got)
		}
		return commit()
	}); err != nil {
		t.Fatal(err)
	}
	if got, want := stat(directory), owner.Uid+strings.TrimPrefix(directoryBefore, "0"); got != want {
		t.Errorf("expected domain directory %s, got %s", want, got)
	}
	if stat(chroot) != chrootBefore || stat(www) != wwwBefore {
		t.Fatal("migration changed the chroot or www directory")
	}
	if err := migrateSiteDirectory(root, s, nil); err != nil {
		t.Fatalf("repeated migration failed: %v", err)
	}

	archived := site{User: owner.Username, Domain: "archived.test", DeletedAt: "2026-01-01"}
	archive := filepath.Join(chroot, archived.Domain)
	if err := os.Mkdir(archive, 0755); err != nil {
		t.Fatal(err)
	}
	if err := migrateSiteDirectory(root, archived, nil); err != nil {
		t.Fatal(err)
	}
	if got := stat(archive); !strings.HasPrefix(got, owner.Uid+":") {
		t.Errorf("archived site's owner was not migrated: %s", got)
	}
	if err := os.Lchown(archive, uid+1, -1); err != nil {
		t.Fatal(err)
	}
	otherOwner := stat(archive)
	if err := migrateSiteDirectory(root, archived, nil); err != nil || stat(archive) != otherOwner {
		t.Fatalf("changed a directory with an existing non-root owner: %v", err)
	}
	linked := site{User: owner.Username, Domain: "linked.test"}
	if err := os.Symlink(www, filepath.Join(chroot, linked.Domain)); err != nil {
		t.Fatal(err)
	}
	if err := migrateSiteDirectory(root, linked, nil); err == nil || stat(www) != wwwBefore {
		t.Fatalf("accepted a symlink or changed its target: %v", err)
	}
}
