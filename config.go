package oncpuselector

import (
	"errors"
	"fmt"

	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/strmatch"
)

// Config holds the YAML configuration for the oncpu_selector probe.
//
//	extensions:
//	  oncpu_selector:
//	    samples_per_second: 20
//	    observers: [cgroup_observer]
//	    include:
//	      - regexp: otel
type Config struct {
	// SamplesPerSecond matches the profiler's own samples_per_second.
	SamplesPerSecond int `mapstructure:"samples_per_second"`
	// Observers are cgroup_observer extensions reporting the cgroups.
	Observers []component.ID `mapstructure:"observers"`
	// Include selects the reported cgroups by path, e.g.
	// /system.slice/otelcol.service; only their processes are sampled.
	Include []strmatch.Config `mapstructure:"include"`
}

func createDefaultConfig() *Config {
	return &Config{SamplesPerSecond: 20}
}

// Validate implements confmap.Validator.
func (c *Config) Validate() error {
	if c.SamplesPerSecond < 1 {
		return fmt.Errorf("oncpu_selector: invalid samples_per_second: %d", c.SamplesPerSecond)
	}
	if len(c.Include) == 0 {
		return errors.New("oncpu_selector: include must select at least one cgroup")
	}
	for _, f := range c.Include {
		if err := f.Validate(); err != nil {
			return fmt.Errorf("oncpu_selector: invalid include: %w", err)
		}
	}
	return nil
}
