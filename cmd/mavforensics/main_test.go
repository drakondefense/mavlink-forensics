package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func runCLI(args ...string) (int, string, string) {
	var o, e bytes.Buffer
	code := run(args, &o, &e)
	return code, o.String(), e.String()
}

func TestExitCodesAndOutput(t *testing.T) {
	pass := "../../testdata/test-passphrase.txt"
	if c, out, _ := runCLI("--passphrase-file", pass, "../../testdata/clean.tlog"); c != exitOK || !strings.Contains(out, "clean") {
		t.Fatalf("clean: %d\n%s", c, out)
	}
	if c, out, _ := runCLI("--passphrase-file", pass, "--expected", "1,255", "../../testdata/attacked.tlog"); c != exitHigh || !strings.Contains(out, "MAV_CMD_NAV_LAND") {
		t.Fatalf("attacked: %d\n%s", c, out)
	}
	if c, _, _ := runCLI("../../testdata/unsigned.tlog"); c != exitMedium {
		t.Fatalf("unsigned: %d", c)
	}
	c, out, _ := runCLI("--json", "--passphrase-file", "1="+pass, "../../testdata/attacked.tlog")
	var j map[string]any
	if c != exitHigh || json.Unmarshal([]byte(out), &j) != nil || len(j["sha256"].(string)) != 64 {
		t.Fatalf("json: %d %.200s", c, out)
	}
	if strings.Contains(out, "drakon-test-passphrase") {
		t.Fatal("passphrase leaked into the report")
	}
}

func TestKeyFormats(t *testing.T) {
	d := t.TempDir()
	raw := bytes.Repeat([]byte{7}, 32)
	for name, content := range map[string][]byte{
		"raw": raw, "hex": []byte(strings.Repeat("07", 32) + "\n"),
		"b64": []byte("BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=\n"),
	} {
		p := filepath.Join(d, name)
		os.WriteFile(p, content, 0o600)
		k, err := loadKey("7="+p, false, 0)
		if err != nil || !bytes.Equal(k.Bytes, raw) || k.SysID != 7 {
			t.Fatalf("%s: %v %+v", name, err, k)
		}
	}
	bad := filepath.Join(d, "bad")
	os.WriteFile(bad, []byte("short"), 0o600)
	if _, err := loadKey(bad, false, 0); err == nil {
		t.Fatal("short key accepted")
	}
	if _, err := loadKey("999="+bad, false, 0); err == nil {
		t.Fatal("bad sysid accepted")
	}
	if c, _, _ := runCLI("--max-mb", "0", "../../testdata/clean.tlog"); c != exitError {
		t.Fatal("size limit not enforced")
	}
}
