package oncpuselector

import "fmt"

// Config holds the YAML configuration for the oncpu_selector probe.
//
//	extensions:
//	  oncpu_selector:
//	    samples_per_second: 20
//	    pids: [1234]
type Config struct {
	// SamplesPerSecond matches the profiler's own samples_per_second.
	SamplesPerSecond int `mapstructure:"samples_per_second"`
	// PIDs are the host process IDs to sample when no Policy is passed to
	// NewProbe; no other process is sampled.
	PIDs []uint32 `mapstructure:"pids"`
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
