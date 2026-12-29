//go:build linux

package cgroupobserver

import (
	"context"
	"time"

	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/extension"
)

var typ = component.MustNewType("cgroup_observer")

// Config holds the YAML configuration for the cgroup_observer extension.
type Config struct {
	// RefreshInterval is how often the cgroup tree is walked.
	RefreshInterval time.Duration `mapstructure:"refresh_interval"`
}

func NewFactory() extension.Factory {
	return extension.NewFactory(
		typ,
		func() component.Config { return &Config{RefreshInterval: 5 * time.Second} },
		func(_ context.Context, set extension.Settings, cfg component.Config) (extension.Extension, error) {
			return newObserver(cfg.(*Config), set.Logger), nil
		},
		component.StabilityLevelDevelopment,
	)
}
