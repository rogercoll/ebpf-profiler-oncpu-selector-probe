//go:build linux && (amd64 || arm64)

package oncpuselector

import (
	"sync"

	"github.com/open-telemetry/opentelemetry-collector-contrib/extension/observer"
	"go.opentelemetry.io/collector/strmatch"
	"go.uber.org/zap"

	"github.com/rogercoll/ebpf-profiler-oncpu-selector-probe/cgroupobserver"
)

var _ observer.Notify = (*cgroups)(nil)

// cgroupMap is the part of *ebpf.Map that cgroups writes to.
type cgroupMap interface {
	Put(key, value any) error
	Delete(key any) error
}

// cgroups writes the IDs of the reported cgroups whose path matches include
// into the eBPF cgroup map.
type cgroups struct {
	id      observer.NotifyID
	include strmatch.Matcher
	logger  *zap.Logger

	mu sync.Mutex
	// m is set by Start before subscribing to the observers.
	m          cgroupMap
	byEndpoint map[observer.EndpointID]uint64
}

func newCgroups(id observer.NotifyID, include strmatch.Matcher, logger *zap.Logger) *cgroups {
	return &cgroups{id: id, include: include, logger: logger, byEndpoint: map[observer.EndpointID]uint64{}}
}

func (c *cgroups) ID() observer.NotifyID { return c.id }

func (c *cgroups) OnAdd(added []observer.Endpoint) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, e := range added {
		c.remove(e.ID)
		cg, ok := e.Details.(*cgroupobserver.Cgroup)
		if !ok || !c.include.Matches(cg.Path) {
			continue
		}
		if err := c.m.Put(cg.ID, uint8(1)); err != nil {
			c.logger.Warn("Failed to select cgroup", zap.String("path", cg.Path), zap.Error(err))
			continue
		}
		c.byEndpoint[e.ID] = cg.ID
	}
}

// OnChange updates the ID of a cgroup that was recreated at the same path,
// e.g. by a restarted systemd unit.
func (c *cgroups) OnChange(changed []observer.Endpoint) {
	c.OnAdd(changed)
}

func (c *cgroups) OnRemove(removed []observer.Endpoint) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, e := range removed {
		c.remove(e.ID)
	}
}

func (c *cgroups) remove(endpoint observer.EndpointID) {
	id, ok := c.byEndpoint[endpoint]
	if !ok {
		return
	}
	delete(c.byEndpoint, endpoint)
	if err := c.m.Delete(id); err != nil {
		c.logger.Warn("Failed to unselect cgroup", zap.Uint64("cgroup_id", id), zap.Error(err))
	}
}
