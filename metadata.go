package oncpuselector

import "go.opentelemetry.io/collector/component"

var (
	Type      = component.MustNewType("oncpu_selector")
	stability = component.StabilityLevelDevelopment
)
