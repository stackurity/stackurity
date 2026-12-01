package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSaveEnrollmentWritesBothFiles(t *testing.T) {
	dir := t.TempDir()
	if err := saveEnrollment(dir, "tok", "STACKURITY_SERVER=x\n"); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{"token": "tok\n", "agent.env": "STACKURITY_SERVER=x\n"} {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || string(b) != want {
			t.Fatalf("%s = %q, %v; want %q", name, b, err, want)
		}
	}
}

// #574: a failed agent.env write must not leave a token behind, or the next
// install run mistakes the host for a manual install and reports success.
func TestSaveEnrollmentEnvFailureLeavesNoToken(t *testing.T) {
	dir := t.TempDir()
	// A non-empty directory where agent.env goes makes the rename fail.
	if err := os.MkdirAll(filepath.Join(dir, "agent.env", "x"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := saveEnrollment(dir, "tok", "STACKURITY_SERVER=x\n"); err == nil {
		t.Fatal("want an error when agent.env cannot be written")
	}
	if _, err := os.Lstat(filepath.Join(dir, "token")); !os.IsNotExist(err) {
		t.Fatalf("token left behind after a failed agent.env write: %v", err)
	}
}

func TestSaveEnrollmentTokenFailureRemovesNewEnv(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "token", "x"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := saveEnrollment(dir, "tok", "STACKURITY_SERVER=x\n"); err == nil {
		t.Fatal("want an error when the token cannot be written")
	}
	if _, err := os.Lstat(filepath.Join(dir, "agent.env")); !os.IsNotExist(err) {
		t.Fatalf("agent.env left behind after a failed token write: %v", err)
	}
}

func TestSaveEnrollmentTokenFailureKeepsExistingEnv(t *testing.T) {
	dir := t.TempDir()
	env := filepath.Join(dir, "agent.env")
	if err := os.WriteFile(env, []byte("old\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "token", "x"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := saveEnrollment(dir, "tok", "new\n"); err == nil {
		t.Fatal("want an error when the token cannot be written")
	}
	if _, err := os.Lstat(env); err != nil {
		t.Fatalf("an agent.env from before (--force) was removed: %v", err)
	}
}
