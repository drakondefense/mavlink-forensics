// Command mavforensics analyses a MAVLink telemetry log (.tlog) and reports
// how the link was authenticated. See README.md.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/drakondefense/mavlink-forensics/analyzer"
	"github.com/drakondefense/mavlink-forensics/mavlink"
)

var version = "0.1.0-dev"

// Exit codes: 0 = no medium/high findings, 1 = error, 2 = medium, 3 = high.
const (
	exitOK     = 0
	exitError  = 1
	exitMedium = 2
	exitHigh   = 3
)

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("mavforensics", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var keys, passes multi
	fs.Var(&keys, "key", "signing key as [SYSID=]FILE; FILE holds 32 raw bytes, 64 hex chars or base64 (repeatable)")
	fs.Var(&passes, "passphrase-file", "[SYSID=]FILE holding a signing passphrase; key = SHA-256(passphrase), as MAVProxy and Mission Planner derive it (repeatable)")
	expected := fs.String("expected", "", "comma-separated system ids expected on the link (e.g. 1,255); others are reported")
	jsonOut := fs.Bool("json", false, "print the full report as JSON")
	maxMB := fs.Int64("max-mb", 1024, "refuse files larger than this many MB")
	events := fs.Int("max-events", 10000, "cap on control events listed")
	showVer := fs.Bool("version", false, "print version and exit")
	fs.Usage = func() {
		fmt.Fprintf(stderr, "usage: mavforensics [flags] FLIGHT.tlog\n\nChecks every MAVLink frame in a telemetry log: signed or not, by which key,\nreplayed, forged, or sent by an unexpected system.\n\nflags:\n")
		fs.PrintDefaults()
		fmt.Fprintf(stderr, "\nexit codes: 0 clean/low, 2 medium findings, 3 high findings, 1 error\n")
	}
	if err := fs.Parse(args); err != nil {
		return exitError
	}
	if *showVer {
		fmt.Fprintln(stdout, "mavforensics", version)
		return exitOK
	}
	if fs.NArg() != 1 {
		fs.Usage()
		return exitError
	}
	opt := analyzer.Options{MaxEvents: *events}
	for i, k := range keys {
		key, err := loadKey(k, false, i)
		if err != nil {
			fmt.Fprintln(stderr, "mavforensics:", err)
			return exitError
		}
		opt.Keys = append(opt.Keys, key)
	}
	for i, k := range passes {
		key, err := loadKey(k, true, i)
		if err != nil {
			fmt.Fprintln(stderr, "mavforensics:", err)
			return exitError
		}
		opt.Keys = append(opt.Keys, key)
	}
	defer func() {
		for _, k := range opt.Keys {
			clear(k.Bytes)
		}
	}()
	if *expected != "" {
		for _, s := range strings.Split(*expected, ",") {
			n, err := strconv.Atoi(strings.TrimSpace(s))
			if err != nil || n < 0 || n > 255 {
				fmt.Fprintf(stderr, "mavforensics: bad system id %q\n", s)
				return exitError
			}
			opt.Expected = append(opt.Expected, n)
		}
	}
	path := fs.Arg(0)
	data, err := readLimited(path, *maxMB<<20)
	if err != nil {
		fmt.Fprintln(stderr, "mavforensics:", err)
		return exitError
	}
	sum := sha256.Sum256(data)
	rep, err := analyzer.AnalyzeTlog(data, opt)
	if err != nil {
		fmt.Fprintln(stderr, "mavforensics:", err)
		return exitError
	}
	if *jsonOut {
		out := struct {
			Tool     string    `json:"tool"`
			Version  string    `json:"version"`
			File     string    `json:"file"`
			SHA256   string    `json:"sha256"`
			Analyzed time.Time `json:"analyzed_at"`
			analyzer.Report
		}{"mavforensics", version, path, hex.EncodeToString(sum[:]), time.Now().UTC(), rep}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(out); err != nil {
			fmt.Fprintln(stderr, "mavforensics:", err)
			return exitError
		}
	} else {
		printText(stdout, path, hex.EncodeToString(sum[:]), rep, len(opt.Keys))
	}
	switch rep.Highest() {
	case "high":
		return exitHigh
	case "medium":
		return exitMedium
	}
	return exitOK
}

func readLimited(path string, max int64) ([]byte, error) {
	f, err := os.Open(path) // #nosec G304 -- the analyst chooses the file
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }() // read-only
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, fmt.Errorf("%s is larger than %d MB (raise --max-mb)", path, max>>20)
	}
	return b, nil
}

// loadKey reads [SYSID=]FILE. Keys are never accepted on the command line,
// where they would land in shell history and process listings.
func loadKey(spec string, passphrase bool, i int) (analyzer.Key, error) {
	sys := -1
	path := spec
	if a, b, ok := strings.Cut(spec, "="); ok {
		n, err := strconv.Atoi(a)
		if err != nil || n < 0 || n > 255 {
			return analyzer.Key{}, fmt.Errorf("bad system id in %q", spec)
		}
		sys, path = n, b
	}
	raw, err := os.ReadFile(path) // #nosec G304 -- the analyst chooses the key file
	if err != nil {
		return analyzer.Key{}, err
	}
	defer clear(raw)
	var key []byte
	if passphrase {
		p := bytes.TrimRight(raw, "\r\n")
		if len(p) == 0 {
			return analyzer.Key{}, fmt.Errorf("%s: empty passphrase", path)
		}
		h := sha256.Sum256(p)
		key = h[:]
	} else {
		key, err = parseKey(raw)
		if err != nil {
			return analyzer.Key{}, fmt.Errorf("%s: %w", path, err)
		}
	}
	name := fmt.Sprintf("key%d", i+1)
	if passphrase {
		name = fmt.Sprintf("passphrase%d", i+1)
	}
	if sys >= 0 {
		name += fmt.Sprintf("@sys%d", sys)
	}
	return analyzer.Key{Name: name, SysID: sys, Bytes: key}, nil
}

func parseKey(raw []byte) ([]byte, error) {
	if len(raw) == mavlink.KeySize {
		return bytes.Clone(raw), nil
	}
	t := strings.TrimSpace(string(raw))
	if b, err := hex.DecodeString(t); err == nil && len(b) == mavlink.KeySize {
		return b, nil
	}
	if b, err := base64.StdEncoding.DecodeString(t); err == nil && len(b) == mavlink.KeySize {
		return b, nil
	}
	return nil, errors.New("key must be 32 raw bytes, 64 hex characters or base64 of 32 bytes")
}

func printText(w io.Writer, path, sum string, r analyzer.Report, nKeys int) {
	p := func(f string, a ...any) { fmt.Fprintf(w, f, a...) }
	p("file      %s\nsha256    %s\n", path, sum)
	if r.First != nil {
		p("span      %s → %s (%s)\n", r.First.Format(time.RFC3339), r.Last.Format(time.RFC3339), r.Last.Sub(*r.First).Round(time.Second))
	}
	p("frames    %d MAVLink 2, %d MAVLink 1, %d bad CRC, %d unparsed bytes\n", r.V2Frames, r.V1Frames, r.BadCRC, r.Unparsed)
	p("signing   %d signed (%d verified, %d bad, %d replayed, %d unchecked), %d unsigned; keys supplied: %d\n",
		r.Signed, r.Verified, r.BadSignature, r.Replayed, r.Unverified, r.Unsigned, nKeys)
	p("\nFINDINGS\n")
	for _, f := range r.Findings {
		p("  [%-6s] %-22s %s\n", strings.ToUpper(f.Severity), f.Code, f.Detail)
	}
	p("\nSOURCES (sysid/compid)\n")
	for _, s := range r.Sources {
		p("  %3d/%-3d  frames %-7d signed %-7d unsigned %-6d verified %-7d bad %-4d replayed %-4d unsigned-after-signing %d\n",
			s.SysID, s.CompID, s.Frames, s.Signed, s.Unsigned, s.Verified, s.Bad, s.Replayed, s.DroppedSigning)
	}
	if len(r.Events) > 0 {
		p("\nCONTROL MESSAGES (first 50; use --json for all)\n")
		for i, e := range r.Events {
			if i == 50 {
				break
			}
			p("  %s  %-7s → %-3d %-26s %-30s %s\n", e.Time.Format("15:04:05.000"), e.From, e.Target, e.Msg, e.Detail, e.Auth)
		}
	}
}
