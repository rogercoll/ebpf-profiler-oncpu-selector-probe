//go:build linux && (amd64 || arm64)

package oncpuselector // import "github.com/rogercoll/ebpf-profiler-oncpu-selector-probe"

import (
	"context"

	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/extension"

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
	return &oncpuSelectorProbe{
		cfg:        cfg.(*Config),
		containers: newContainers(observer.NotifyID(set.ID.String()), set.Logger),
	}, nil
}
