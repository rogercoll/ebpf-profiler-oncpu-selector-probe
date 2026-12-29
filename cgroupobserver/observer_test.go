//go:build linux

package cgroupobserver

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"go.uber.org/zap"
)

func TestListEndpoints(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "system.slice", "otelcol.service"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Files such as cgroup.procs are not cgroups.
	if err := os.WriteFile(filepath.Join(root, "cgroup.procs"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	var st syscall.Stat_t
	if err := syscall.Stat(filepath.Join(root, "system.slice", "otelcol.service"), &st); err != nil {
		t.Fatal(err)
	}

	o := &cgroupObserver{root: root, logger: zap.NewNop()}
	endpoints := o.ListEndpoints()
	if len(endpoints) != 2 {
		t.Fatalf("want 2 cgroups, got %v", endpoints)
	}
	got := endpoints[1].Details.(*Cgroup)
	if *got != (Cgroup{Path: "/system.slice/otelcol.service", ID: st.Ino}) || endpoints[1].ID != "/system.slice/otelcol.service" {
		t.Errorf("unexpected endpoint %v", endpoints[1])
	}
}
