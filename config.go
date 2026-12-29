package oncpuselector

import (
	"fmt"

	"go.opentelemetry.io/collector/component"
)

// Config holds the YAML configuration for the oncpu_selector probe.
//
//	extensions:
//	  oncpu_selector:
//	    samples_per_second: 20
//	    observers: [docker_observer]
type Config struct {
	// SamplesPerSecond matches the profiler's own samples_per_second.
	SamplesPerSecond int `mapstructure:"samples_per_second"`
	// Observers are observer extensions, e.g. docker_observer or
	// k8s_observer; only the processes of the containers they report are
	// sampled.
	Observers []component.ID `mapstructure:"observers"`
}

func createDefaultConfig() *Config {
	return &Config{SamplesPerSecond: 20}
}

// Validate implements confmap.Validator.
func (c *Config) Validate() error {
	if c.SamplesPerSecond < 1 {
		return fmt.Errorf("oncpu_selector: invalid samples_per_second: %d", c.SamplesPerSecond)
	}
	return nil
}
