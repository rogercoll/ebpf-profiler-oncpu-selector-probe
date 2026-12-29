package oncpuselector

import (
	"testing"

	"go.opentelemetry.io/collector/strmatch"
)

func TestValidate(t *testing.T) {
	include := []strmatch.Config{{Regex: "otel"}}
	for name, tc := range map[string]struct {
		cfg     Config
		wantErr bool
	}{
		"valid":              {Config{SamplesPerSecond: 20, Include: include}, false},
		"zero samples":       {Config{SamplesPerSecond: 0, Include: include}, true},
		"no include":         {Config{SamplesPerSecond: 20}, true},
		"invalid include":    {Config{SamplesPerSecond: 20, Include: []strmatch.Config{{Regex: "("}}}, true},
		"empty include item": {Config{SamplesPerSecond: 20, Include: []strmatch.Config{{}}}, true},
	} {
		if err := tc.cfg.Validate(); (err != nil) != tc.wantErr {
			t.Errorf("%s: got err %v, want err %v", name, err, tc.wantErr)
		}
	}
}
