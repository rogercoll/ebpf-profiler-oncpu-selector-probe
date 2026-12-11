package oncpuselector

import (
	"fmt"
	"time"
)

// defaultRetryInterval is used when Config.RetryInterval is zero.
const defaultRetryInterval = 10 * time.Second

// Config holds the YAML configuration for the oncpu_selector probe.
//
//	extensions:
//	  oncpu_selector:
//	    samples_per_second: 20
//	    pids: [1234]
//	    retry_interval: 10s
type Config struct {
	// SamplesPerSecond matches the profiler's own samples_per_second.
	SamplesPerSecond int `mapstructure:"samples_per_second"`
	// PIDs are the host process IDs to sample when no Policy is passed to
	// NewProbe; no other process is sampled.
	PIDs []uint32 `mapstructure:"pids"`
	// RetryInterval is how often skipped processes are asked about again, as
	// the policy may select them later, e.g. once discovery finds them.
	// Zero means 10s.
	RetryInterval time.Duration `mapstructure:"retry_interval"`
}

func createDefaultConfig() *Config {
	return &Config{SamplesPerSecond: 20, RetryInterval: defaultRetryInterval}
}

// Validate implements confmap.Validator.
func (c *Config) Validate() error {
	if c.SamplesPerSecond < 1 {
		return fmt.Errorf("oncpu_selector: invalid samples_per_second: %d", c.SamplesPerSecond)
	}
	if c.RetryInterval < 0 {
		return fmt.Errorf("oncpu_selector: invalid retry_interval: %s", c.RetryInterval)
	}
	return nil
}

func (c *Config) retryInterval() time.Duration {
	if c.RetryInterval == 0 {
		return defaultRetryInterval
	}
	return c.RetryInterval
}
