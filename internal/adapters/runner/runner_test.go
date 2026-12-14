package runner

import (
	"context"
	"strings"
	"testing"
)

func TestRejectsShell(t *testing.T) {
	_, err := Exec{}.Run(context.Background(), "bash", "-c", "id")
	if err == nil {
		t.Fatal("bash was accepted")
	}
	_, err = Exec{}.Run(context.Background(), "sshd", "-t;id")
	if err == nil || !strings.Contains(err.Error(), "allowlist") {
		t.Fatalf("injection: %v", err)
	}
	_, err = Exec{}.Run(context.Background(), "sysctl", "-n", "kernel.randomize_va_space;id")
	if err == nil {
		t.Fatal("sysctl injection accepted")
	}
}
