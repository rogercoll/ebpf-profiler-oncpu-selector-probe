package oncpuselector

import (
	"testing"
	"time"
)

func TestValidate(t *testing.T) {
	for samples, wantErr := range map[int]bool{20: false, 1: false, 0: true, -1: true} {
		err := (&Config{SamplesPerSecond: samples}).Validate()
		if (err != nil) != wantErr {
			t.Errorf("samples_per_second %d: got err %v, want err %v", samples, err, wantErr)
		}
	}
	for interval, wantErr := range map[time.Duration]bool{time.Second: false, 0: false, -time.Second: true} {
		err := (&Config{SamplesPerSecond: 20, RetryInterval: interval}).Validate()
		if (err != nil) != wantErr {
			t.Errorf("retry_interval %s: got err %v, want err %v", interval, err, wantErr)
		}
	}
}

func TestRetryIntervalDefault(t *testing.T) {
	if got := (&Config{}).retryInterval(); got != defaultRetryInterval {
		t.Errorf("zero retry_interval: got %s, want %s", got, defaultRetryInterval)
	}
	if got := (&Config{RetryInterval: time.Second}).retryInterval(); got != time.Second {
		t.Errorf("retry_interval 1s: got %s", got)
	}
}
