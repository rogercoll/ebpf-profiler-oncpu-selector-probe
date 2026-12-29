package oncpuselector

import "testing"

func TestValidate(t *testing.T) {
	for samples, wantErr := range map[int]bool{20: false, 1: false, 0: true, -1: true} {
		err := (&Config{SamplesPerSecond: samples}).Validate()
		if (err != nil) != wantErr {
			t.Errorf("samples_per_second %d: got err %v, want err %v", samples, err, wantErr)
		}
	}
}
