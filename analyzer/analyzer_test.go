package analyzer

import (
	"crypto/sha256"
	"os"
	"strings"
	"testing"
)

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("../testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func key() []Key {
	k := sha256.Sum256([]byte("drakon-test-passphrase"))
	return []Key{{Name: "test", SysID: -1, Bytes: k[:]}}
}

func codes(r Report) string {
	var s []string
	for _, f := range r.Findings {
		s = append(s, f.Severity+":"+f.Code)
	}
	return strings.Join(s, ",")
}

func TestCleanFlight(t *testing.T) {
	r, err := AnalyzeTlog(fixture(t, "clean.tlog"), Options{Keys: key(), Expected: []int{1, 255}})
	if err != nil {
		t.Fatal(err)
	}
	if codes(r) != "info:clean" || r.Verified != r.V2Frames || r.Highest() != "info" {
		t.Fatalf("clean flight: %s verified=%d frames=%d", codes(r), r.Verified, r.V2Frames)
	}
	var sawArm bool
	for _, e := range r.Events {
		if e.Detail == "MAV_CMD_COMPONENT_ARM_DISARM" && e.Target == 1 && e.Auth == "verified:test" {
			sawArm = true
		}
	}
	if !sawArm {
		t.Fatalf("ARM command not attributed: %+v", r.Events)
	}
}

func TestAttackedFlight(t *testing.T) {
	r, err := AnalyzeTlog(fixture(t, "attacked.tlog"), Options{Keys: key(), Expected: []int{1, 255}})
	if err != nil {
		t.Fatal(err)
	}
	got := codes(r)
	for _, want := range []string{"high:unsigned_control", "high:bad_signature", "high:replay", "high:signing_downgrade", "medium:unexpected_system"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %s in %s", want, got)
		}
	}
	if strings.Contains(got, "clean") || r.Unparsed == 0 {
		t.Errorf("attacked flight misjudged: %s unparsed=%d", got, r.Unparsed)
	}
	var land, param bool
	for _, e := range r.Events {
		land = land || (e.Detail == "MAV_CMD_NAV_LAND" && e.Auth == "unsigned")
		param = param || (strings.HasPrefix(e.Detail, "FENCE_ENABLE = 0") && e.Auth == "unsigned")
	}
	if !land || !param {
		t.Errorf("injected LAND/PARAM_SET not in timeline: %+v", r.Events)
	}
}

func TestKeylessStillUseful(t *testing.T) {
	r, err := AnalyzeTlog(fixture(t, "attacked.tlog"), Options{})
	if err != nil {
		t.Fatal(err)
	}
	got := codes(r)
	for _, want := range []string{"high:unsigned_control", "high:signing_downgrade", "info:unverified"} {
		if !strings.Contains(got, want) {
			t.Errorf("keyless: missing %s in %s", want, got)
		}
	}
	if r.BadSignature != 0 {
		t.Error("keyless mode must not call signatures bad")
	}
}

func TestUnsignedLinkAndBenchSetup(t *testing.T) {
	r, _ := AnalyzeTlog(fixture(t, "unsigned.tlog"), Options{})
	if !strings.Contains(codes(r), "medium:signing_not_used") || r.V1Frames != 20 {
		t.Fatalf("unsigned link: %s v1=%d", codes(r), r.V1Frames)
	}
	r, _ = AnalyzeTlog(fixture(t, "setup-signing.tlog"), Options{Keys: key()})
	if !strings.HasPrefix(codes(r), "high:signing_key_on_link") {
		t.Fatalf("setup signing: %s", codes(r))
	}
}

func TestNotATlog(t *testing.T) {
	if _, err := AnalyzeTlog([]byte("this is not telemetry at all, just text"), Options{}); err != ErrNoRecords {
		t.Fatalf("got %v", err)
	}
}

func FuzzAnalyzeTlog(f *testing.F) {
	for _, n := range []string{"clean.tlog", "attacked.tlog", "unsigned.tlog"} {
		b, _ := os.ReadFile("../testdata/" + n)
		f.Add(b[:min(len(b), 600)])
	}
	k := key()
	f.Fuzz(func(t *testing.T, data []byte) {
		r, err := AnalyzeTlog(data, Options{Keys: k, Expected: []int{1}})
		if err == nil && r.Records == 0 {
			t.Fatal("success with no records")
		}
	})
}
