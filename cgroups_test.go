//go:build linux && (amd64 || arm64)

package oncpuselector

import (
	"maps"
	"slices"
	"testing"

	"github.com/open-telemetry/opentelemetry-collector-contrib/extension/observer"
	"go.opentelemetry.io/collector/strmatch"
	"go.uber.org/zap"

	"github.com/rogercoll/ebpf-profiler-oncpu-selector-probe/cgroupobserver"
)

type fakeMap map[uint64]any

func (f fakeMap) Put(k, v any) error { f[k.(uint64)] = v; return nil }
func (f fakeMap) Delete(k any) error { delete(f, k.(uint64)); return nil }

func cgroup(path string, id uint64) observer.Endpoint {
	return observer.Endpoint{ID: observer.EndpointID(path), Details: &cgroupobserver.Cgroup{Path: path, ID: id}}
}

func TestCgroups(t *testing.T) {
	m := fakeMap{}
	c := newCgroups("test", strmatch.New([]strmatch.Config{{Regex: "otel"}}), zap.NewNop())
	c.m = m
	selected := func() []uint64 { return slices.Sorted(maps.Keys(m)) }

	c.OnAdd([]observer.Endpoint{
		cgroup("/system.slice/otelcol.service", 1),
		cgroup("/system.slice/sshd.service", 2),
		{ID: "ctr", Details: &observer.Container{ContainerID: "otel"}},
	})
	if got := selected(); !slices.Equal(got, []uint64{1}) {
		t.Fatalf("want only the otel cgroup selected, got %v", got)
	}

	// A restarted unit gets a new cgroup at the same path.
	c.OnChange([]observer.Endpoint{cgroup("/system.slice/otelcol.service", 3)})
	if got := selected(); !slices.Equal(got, []uint64{3}) {
		t.Fatalf("changed cgroup must move from 1 to 3, got %v", got)
	}

	c.OnRemove([]observer.Endpoint{cgroup("/system.slice/otelcol.service", 3)})
	if len(m) != 0 {
		t.Fatalf("removed cgroup must be unselected, got %v", selected())
	}
}
