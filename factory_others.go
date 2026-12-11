//go:build !(linux && (amd64 || arm64))

package oncpuselector

import (
	"context"
	"errors"

	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/extension"
)

// NewFactory returns an extension.Factory for the oncpu_selector extension.
// The oncpu_selector extension is only functional on Linux amd64/arm64.
func NewFactory() extension.Factory {
	return extension.NewFactory(
		Type,
		func() component.Config { return createDefaultConfig() },
		func(_ context.Context, _ extension.Settings, _ component.Config) (extension.Extension, error) {
			return nil, errors.New("oncpu_selector extension is only supported on Linux amd64/arm64")
		},
		stability,
	)
}
