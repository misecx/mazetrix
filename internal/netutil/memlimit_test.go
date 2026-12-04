package netutil

import "testing"

func TestListenTCPAndReusePort(t *testing.T) {
	ln, err := Listen("tcp", "127.0.0.1:0", false)
	if err != nil {
		t.Fatalf("Listen false: %v", err)
	}
	_ = ln.Close()

	ln2, err := Listen("tcp", "127.0.0.1:0", true)
	if err != nil {
		t.Fatalf("Listen true: %v", err)
	}
	_ = ln2.Close()
}

func TestWantReusePortEnv(t *testing.T) {
	t.Setenv("MAZETRIX_REUSEPORT", "")
	if WantReusePort() {
		t.Fatal("expected WantReusePort false when unset")
	}
	t.Setenv("MAZETRIX_REUSEPORT", "1")
	if !WantReusePort() {
		t.Fatal("expected WantReusePort true when 1")
	}
}

func TestApplyAutoMemLimitRespectsExplicitEnv(t *testing.T) {
	t.Setenv("GOMEMLIMIT", "512MiB")
	if _, applied := ApplyAutoMemLimit(); applied {
		t.Fatal("expected ApplyAutoMemLimit to skip when GOMEMLIMIT is set")
	}
}
