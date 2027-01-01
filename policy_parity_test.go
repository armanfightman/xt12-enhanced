package main

import (
	"encoding/json"
	"os/exec"
	"testing"
)

// Host-only contract: Docker and the ARM guest do not need a JS runtime.
func TestPolicyParity(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("NOT TESTED: Node.js unavailable for offline draft parity")
	}
	out, err := exec.Command(node, "tools/validation-test.cjs", "--json").Output()
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Name, Raw, Normalized string
		Valid                 bool
	}
	if err := json.Unmarshal(out, &cases); err != nil || len(cases) < 100 {
		t.Fatalf("incomplete JS corpus (%d): %v", len(cases), err)
	}
	accepted := 0
	for _, c := range cases {
		p, err := parse([]byte(c.Raw))
		if (err == nil) != c.Valid || (c.Normalized != "") != c.Valid {
			t.Errorf("%s: expected valid=%v, browser=%v, Core error=%v", c.Name, c.Valid, c.Normalized != "", err)
			continue
		}
		if c.Valid {
			canonical, err := json.Marshal(p.Config)
			if err != nil || string(canonical) != c.Normalized {
				t.Errorf("%s: canonical policies disagree", c.Name)
			}
			accepted++
		}
	}
	t.Logf("paired inputs=%d valid=%d invalid=%d", len(cases), accepted, len(cases)-accepted)
}
