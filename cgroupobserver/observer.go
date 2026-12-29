//go:build linux

// Package cgroupobserver provides an observer extension that reports every
// cgroup v2 directory as an endpoint.
package cgroupobserver // import "github.com/rogercoll/ebpf-profiler-oncpu-selector-probe/cgroupobserver"

import (
	"context"
	"io/fs"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/open-telemetry/opentelemetry-collector-contrib/extension/observer"
	"github.com/open-telemetry/opentelemetry-collector-contrib/extension/observer/endpointswatcher"
	"go.opentelemetry.io/collector/component"
	"go.uber.org/zap"
)

// CgroupType is the endpoint type of a cgroup.
const CgroupType observer.EndpointType = "cgroup"

var _ observer.EndpointDetails = (*Cgroup)(nil)

// Cgroup is a cgroup v2 directory.
type Cgroup struct {
	// Path is relative to the cgroup root, as in /proc/<pid>/cgroup, e.g.
	// /system.slice/otelcol.service.
	Path string
	// ID is the inode of the directory, the same as bpf_get_current_cgroup_id.
	ID uint64
}

func (c *Cgroup) Env() observer.EndpointEnv {
	return observer.EndpointEnv{"path": c.Path, "cgroup_id": c.ID}
}

func (*Cgroup) Type() observer.EndpointType { return CgroupType }

type cgroupObserver struct {
	*endpointswatcher.EndpointsWatcher
	root   string
	logger *zap.Logger
}

func newObserver(cfg *Config, logger *zap.Logger) *cgroupObserver {
	o := &cgroupObserver{root: "/sys/fs/cgroup", logger: logger}
	o.EndpointsWatcher = endpointswatcher.New(o, cfg.RefreshInterval, logger)
	return o
}

func (*cgroupObserver) Start(context.Context, component.Host) error { return nil }

func (o *cgroupObserver) Shutdown(context.Context) error {
	o.StopListAndWatch()
	return nil
}

// ListEndpoints implements endpointswatcher.EndpointsLister.
func (o *cgroupObserver) ListEndpoints() []observer.Endpoint {
	var endpoints []observer.Endpoint
	err := filepath.WalkDir(o.root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if p == o.root {
				return err
			}
			// Cgroups come and go while walking.
			return nil
		}
		if !d.IsDir() || p == o.root {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		path := strings.TrimPrefix(p, o.root)
		endpoints = append(endpoints, observer.Endpoint{
			ID:      observer.EndpointID(path),
			Target:  path,
			Details: &Cgroup{Path: path, ID: info.Sys().(*syscall.Stat_t).Ino},
		})
		return nil
	})
	if err != nil {
		o.logger.Warn("Failed to list cgroups", zap.Error(err))
	}
	return endpoints
}
