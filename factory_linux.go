//go:build linux && (amd64 || arm64)

package oncpuselector // import "github.com/rogercoll/ebpf-profiler-oncpu-selector-probe"

import (
	"context"

	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/extension"
	"go.opentelemetry.io/collector/strmatch"

	"github.com/open-telemetry/opentelemetry-collector-contrib/extension/observer"
)

func NewFactory() extension.Factory {
	return extension.NewFactory(
		Type,
		func() component.Config { return createDefaultConfig() },
		createExtension,
		stability,
	)
}

func createExtension(_ context.Context, set extension.Settings, cfg component.Config) (extension.Extension, error) {
	c := cfg.(*Config)
	return &oncpuSelectorProbe{
		cfg:     c,
		cgroups: newCgroups(observer.NotifyID(set.ID.String()), strmatch.New(c.Include), set.Logger),
	}, nil
}
