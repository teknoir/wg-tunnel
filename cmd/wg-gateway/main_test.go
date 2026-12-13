package main

import (
	"strings"
	"testing"
)

func TestRunRejectsInvalidFrameAncestors(t *testing.T) {
	err := run([]string{
		"--hub-url", "http://wg-hub.test:8081",
		"--namespace", "ns",
		"--device", "dev",
		"--frame-ancestors", "http://insecure.example.com",
	})
	if err == nil || !strings.Contains(err.Error(), "frame-ancestors") {
		t.Fatalf("run with bad --frame-ancestors: got %v, want frame-ancestors error", err)
	}
}

func TestRunRejectsInvalidFrameAncestorsEnv(t *testing.T) {
	t.Setenv("FRAME_ANCESTORS", "https://*.teknoir.cloud")
	err := run([]string{
		"--hub-url", "http://wg-hub.test:8081",
		"--namespace", "ns",
		"--device", "dev",
	})
	if err == nil || !strings.Contains(err.Error(), "frame-ancestors") {
		t.Fatalf("run with bad FRAME_ANCESTORS env: got %v, want frame-ancestors error", err)
	}
}
