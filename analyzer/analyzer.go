// Package analyzer reads MAVLink telemetry logs (.tlog) after a flight and
// reports how the link was authenticated: which frames were signed and by
// which key, which control messages arrived unsigned, forged or replayed
// signatures, signing downgrades, signing keys sent over the link, and
// unexpected systems talking on it.
package analyzer

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/drakondefense/mavlink-forensics/mavlink"
)

// Key is a candidate signing key. SysID -1 means "try for any system".
type Key struct {
	Name  string
	SysID int
	Bytes []byte
}

// Options tune an analysis.
type Options struct {
	Keys []Key
	// Expected lists system ids that are supposed to be on this link (the
	// vehicles and the GCS). When set, any other sysid is reported.
	Expected []int
	// MaxEvents caps the control-message timeline (default 10000).
	MaxEvents int
}

// Finding is one forensic observation.
type Finding struct {
	Severity string `json:"severity"` // high | medium | low | info
	Code     string `json:"code"`
	Count    int    `json:"count"`
	Detail   string `json:"detail"`
}

// Event is a control message seen on the link.
type Event struct {
	Time   time.Time `json:"time"`
	From   string    `json:"from"` // sysid/compid
	Msg    string    `json:"msg"`
	Detail string    `json:"detail,omitempty"`
	Target int       `json:"target_sysid"`
	Auth   string    `json:"auth"` // verified:<key> | unsigned | bad_signature | replayed | unverified
}

// Source summarises one sysid/compid on the link.
type Source struct {
	SysID    int `json:"sysid"`
	CompID   int `json:"compid"`
	Frames   int `json:"frames"`
	Signed   int `json:"signed"`
	Unsigned int `json:"unsigned"`
	Verified int `json:"verified"`
	Bad      int `json:"bad_signature"`
	Replayed int `json:"replayed"`
	// DroppedSigning: sent unsigned frames after it had been signing.
	DroppedSigning int `json:"unsigned_after_signing"`
}

// Report is the result of analysing one log.
type Report struct {
	Format       string         `json:"format"`
	Bytes        int64          `json:"bytes"`
	Records      int            `json:"records"`
	V2Frames     int            `json:"mavlink2_frames"`
	V1Frames     int            `json:"mavlink1_frames"`
	BadCRC       int            `json:"bad_crc"`
	UnknownMsgs  int            `json:"unknown_message_ids"`
	Unparsed     int            `json:"unparsed_bytes"`
	First        *time.Time     `json:"first,omitempty"`
	Last         *time.Time     `json:"last,omitempty"`
	Signed       int            `json:"signed"`
	Unsigned     int            `json:"unsigned"`
	Verified     int            `json:"verified"`
	BadSignature int            `json:"bad_signature"`
	Replayed     int            `json:"replayed"`
	Unverified   int            `json:"signed_but_unverified"`
	ByKey        map[string]int `json:"verified_by_key"`
	Sources      []Source       `json:"sources"`
	Events       []Event        `json:"control_events"`
	EventsCapped bool           `json:"control_events_truncated,omitempty"`
	Findings     []Finding      `json:"findings"`
}

// Highest returns the most severe finding level ("" if none).
func (r Report) Highest() string {
	order := map[string]int{"info": 1, "low": 2, "medium": 3, "high": 4}
	best := ""
	for _, f := range r.Findings {
		if order[f.Severity] > order[best] {
			best = f.Severity
		}
	}
	return best
}

type srcKey struct{ sys, comp byte }
type streamKey struct{ sys, comp, link byte }

const (
	sysRadio   = 51  // SiK radios inject RADIO_STATUS unsigned
	msgRadio   = 109 // RADIO_STATUS
	skewLimit  = 10 * time.Minute
	defaultMax = 10000
)

// ErrNoRecords means the input held no MAVLink records.
var ErrNoRecords = errors.New("analyzer: no MAVLink records found (is this a .tlog?)")

// AnalyzeTlog parses a .tlog: records of an 8-byte big-endian microsecond
// UNIX timestamp followed by one MAVLink packet (Mission Planner, MAVProxy,
// QGroundControl format).
func AnalyzeTlog(data []byte, opt Options) (Report, error) {
	rep := Report{Format: "tlog", Bytes: int64(len(data)), ByKey: map[string]int{}, Events: []Event{}, Findings: []Finding{}}
	if opt.MaxEvents <= 0 {
		opt.MaxEvents = defaultMax
	}
	bySys := map[int][]Key{}
	var anyKeys []Key
	for _, k := range opt.Keys {
		if k.SysID < 0 {
			anyKeys = append(anyKeys, k)
		} else {
			bySys[k.SysID] = append(bySys[k.SysID], k)
		}
	}
	expected := map[int]bool{}
	for _, s := range opt.Expected {
		expected[s] = true
	}
	srcs := map[srcKey]*Source{}
	lastVerified := map[streamKey]uint64{}
	lastSeen := map[streamKey]uint64{}
	everSigned := map[srcKey]bool{}
	var (
		setupSigning, unsignedCtl, badCtl, replayCtl, regressions, skewed, oldTS int
		foreign                                                                  = map[int]int{}
		ctlKinds                                                                 = map[string]int{}
	)

	src := func(sys, comp byte) *Source {
		k := srcKey{sys, comp}
		s := srcs[k]
		if s == nil {
			s = &Source{SysID: int(sys), CompID: int(comp)}
			srcs[k] = s
		}
		return s
	}

	for i := 0; i+8 < len(data); {
		usec := binary.BigEndian.Uint64(data[i : i+8])
		if usec > math.MaxInt64 { // hostile or corrupt record: clamp instead of wrapping negative
			usec = math.MaxInt64
		}
		p := i + 8
		when := time.UnixMicro(int64(usec)).UTC() // #nosec G115 -- clamped to MaxInt64 above
		switch data[p] {
		case mavlink.STX:
			f, n, err := mavlink.Decode(data[p:])
			if errors.Is(err, mavlink.ErrBadCRC) {
				rep.BadCRC++
				i = p + n
				continue
			}
			if err != nil {
				rep.Unparsed++
				i++
				continue
			}
			i = p + n
			rep.Records++
			rep.V2Frames++
			if !f.CRCChecked {
				rep.UnknownMsgs++
			}
			if rep.First == nil {
				rep.First = &when
			}
			rep.Last = &when
			s := src(f.SysID, f.CompID)
			s.Frames++
			if len(expected) > 0 && !expected[int(f.SysID)] && f.SysID != sysRadio {
				foreign[int(f.SysID)]++
			}
			if f.MsgID == mavlink.MsgSetupSigning {
				setupSigning++
			}
			auth := "unsigned"
			sk := streamKey{f.SysID, f.CompID, f.LinkID}
			if f.Signed() {
				rep.Signed++
				s.Signed++
				everSigned[srcKey{f.SysID, f.CompID}] = true
				if d := mavlink.TimeOf(f.Timestamp).Sub(when); d > skewLimit || d < -skewLimit {
					skewed++
				}
				cands := append(slices.Clone(bySys[int(f.SysID)]), anyKeys...)
				// A GCS signs with the key of the vehicle it talks to, so
				// fall back to every key before calling a signature bad.
				for sys, ks := range bySys {
					if sys != int(f.SysID) {
						cands = append(cands, ks...)
					}
				}
				var who *Key
				for j := range cands {
					if f.SignedBy(cands[j].Bytes) {
						who = &cands[j]
						break
					}
				}
				switch {
				case len(cands) == 0:
					rep.Unverified++
					auth = "unverified"
					if prev, ok := lastSeen[sk]; ok && f.Timestamp <= prev {
						regressions++
					}
					lastSeen[sk] = max(lastSeen[sk], f.Timestamp)
				case who == nil:
					rep.BadSignature++
					s.Bad++
					auth = "bad_signature"
				case f.Timestamp <= lastVerified[sk] && lastVerified[sk] != 0:
					rep.Replayed++
					s.Replayed++
					auth = "replayed"
				default:
					lastVerified[sk] = f.Timestamp
					rep.Verified++
					s.Verified++
					rep.ByKey[who.Name]++
					auth = "verified:" + who.Name
				}
			} else {
				rep.Unsigned++
				s.Unsigned++
				if everSigned[srcKey{f.SysID, f.CompID}] && f.MsgID != msgRadio && f.SysID != sysRadio {
					s.DroppedSigning++
				}
			}
			if mavlink.ControlMessages[f.MsgID] {
				switch auth {
				case "unsigned":
					unsignedCtl++
					ctlKinds[f.Name()]++
				case "bad_signature":
					badCtl++
				case "replayed":
					replayCtl++
				}
				if len(rep.Events) < opt.MaxEvents {
					detail, target := describe(f)
					rep.Events = append(rep.Events, Event{Time: when, From: fmt.Sprintf("%d/%d", f.SysID, f.CompID),
						Msg: f.Name(), Detail: detail, Target: target, Auth: auth})
				} else {
					rep.EventsCapped = true
				}
			}
		case mavlink.STXv1:
			if p+8 > len(data) {
				rep.Unparsed += len(data) - i
				i = len(data)
				continue
			}
			plen := int(data[p+1])
			n := 6 + plen + 2
			if p+n > len(data) {
				rep.Unparsed++
				i++
				continue
			}
			id := uint32(data[p+5])
			if extra, ok := mavlink.CRCExtra(id); ok && !v1CRCok(data[p:p+n], extra) {
				rep.BadCRC++
				i = p + n
				continue
			}
			i = p + n
			rep.Records++
			rep.V1Frames++
			rep.Unsigned++
			if rep.First == nil {
				rep.First = &when
			}
			rep.Last = &when
			s := src(data[p+3], data[p+4])
			s.Frames++
			s.Unsigned++
			if mavlink.ControlMessages[id] {
				unsignedCtl++
				ctlKinds[mavlink.MsgName(id)+" (MAVLink 1)"]++
			}
		default:
			rep.Unparsed++
			i++
		}
	}
	if rep.Records == 0 {
		return rep, ErrNoRecords
	}
	if rep.First != nil && rep.First.Before(time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)) {
		oldTS++
	}

	for _, s := range srcs {
		rep.Sources = append(rep.Sources, *s)
	}
	sort.Slice(rep.Sources, func(a, b int) bool {
		if rep.Sources[a].SysID != rep.Sources[b].SysID {
			return rep.Sources[a].SysID < rep.Sources[b].SysID
		}
		return rep.Sources[a].CompID < rep.Sources[b].CompID
	})

	add := func(sev, code string, n int, format string, a ...any) {
		if n > 0 {
			rep.Findings = append(rep.Findings, Finding{Severity: sev, Code: code, Count: n, Detail: fmt.Sprintf(format, a...)})
		}
	}
	linkSigned := rep.Signed > 0
	add("high", "signing_key_on_link", setupSigning,
		"%d SETUP_SIGNING message(s) crossed this link. They carry the signing key in clear text: expected only on a USB/serial bench link; on a radio link, treat the key as compromised", setupSigning)
	if linkSigned {
		add("high", "unsigned_control", unsignedCtl, "%d control message(s) arrived unsigned on a link that uses signing (possible injection): %s", unsignedCtl, kinds(ctlKinds))
	} else {
		add("medium", "signing_not_used", rep.Records, "no frame on this link was signed: anyone in radio range could send commands that look legitimate")
		add("info", "unsigned_control", unsignedCtl, "%d control message(s), all unsigned: %s", unsignedCtl, kinds(ctlKinds))
	}
	add("high", "bad_signature", rep.BadSignature, "%d signed frame(s) match none of the supplied keys (%d of them control messages): forged, corrupted, or signed with a key you didn't supply", rep.BadSignature, badCtl)
	add("high", "replay", rep.Replayed, "%d validly signed frame(s) reused an old timestamp on their stream (%d control messages): replay", rep.Replayed, replayCtl)
	dropped := 0
	var who []string
	for _, s := range rep.Sources {
		if s.DroppedSigning > 0 {
			dropped += s.DroppedSigning
			who = append(who, fmt.Sprintf("%d/%d", s.SysID, s.CompID))
		}
	}
	add("high", "signing_downgrade", dropped, "%d unsigned frame(s) from component(s) that had been signing (%s): signing was turned off or another device is impersonating them", dropped, strings.Join(who, ", "))
	var fs []string
	nForeign := 0
	for sys, n := range foreign {
		fs = append(fs, fmt.Sprintf("%d (%d frames)", sys, n))
		nForeign += n
	}
	sort.Strings(fs)
	add("medium", "unexpected_system", len(fs), "system ids not in the expected list: %s", strings.Join(fs, ", "))
	add("medium", "timestamp_regression", regressions, "%d signed frame(s) went backwards in time on their stream (no key supplied, so replay vs. forgery can't be told apart)", regressions)
	if rep.Unverified > 0 {
		add("info", "unverified", rep.Unverified, "%d signed frame(s) not checked: supply the signing key (--key or --passphrase-file) to verify them", rep.Unverified)
	}
	add("low", "signing_clock_skew", skewed, "%d signed frame(s) carry a signing time more than %s from the log time (vehicle clock not set from GPS, or crafted timestamps)", skewed, skewLimit)
	if rep.V2Frames+rep.V1Frames > 0 {
		ratio := float64(rep.BadCRC) / float64(rep.V2Frames+rep.V1Frames+rep.BadCRC)
		sev := "info"
		if ratio > 0.05 {
			sev = "low"
		}
		add(sev, "bad_crc", rep.BadCRC, "%d frame(s) failed their checksum (%.1f%%): radio noise, interference, or malformed injection", rep.BadCRC, math.Round(ratio*1000)/10)
	}
	add("info", "log_clock", oldTS, "log timestamps start before the year 2000: the recording PC's clock may be wrong")
	order := map[string]int{"high": 0, "medium": 1, "low": 2, "info": 3}
	sort.SliceStable(rep.Findings, func(a, b int) bool { return order[rep.Findings[a].Severity] < order[rep.Findings[b].Severity] })
	if len(rep.Findings) == 0 || rep.Highest() == "info" && linkSigned && rep.BadSignature == 0 && rep.Unverified == 0 {
		rep.Findings = append([]Finding{{Severity: "info", Code: "clean", Count: rep.Verified,
			Detail: "every MAVLink 2 frame was signed by a supplied key, timestamps only moved forward, no unsigned control messages"}}, rep.Findings...)
	}
	return rep, nil
}

func kinds(m map[string]int) string {
	var out []string
	for k, n := range m {
		out = append(out, fmt.Sprintf("%s×%d", k, n))
	}
	sort.Strings(out)
	return strings.Join(out, ", ")
}

func v1CRCok(frame []byte, extra byte) bool {
	n := len(frame)
	crc := uint16(0xffff)
	acc := func(b byte) {
		t := b ^ byte(crc&0xff)
		t ^= t << 4
		crc = (crc >> 8) ^ (uint16(t) << 8) ^ (uint16(t) << 3) ^ (uint16(t) >> 4)
	}
	for _, b := range frame[1 : n-2] {
		acc(b)
	}
	acc(extra)
	return crc == binary.LittleEndian.Uint16(frame[n-2:])
}

// pad returns p zero-extended to n bytes (MAVLink 2 trims trailing zeros).
func pad(p []byte, n int) []byte {
	out := make([]byte, max(n, len(p)))
	copy(out, p)
	return out
}

// describe extracts a human-readable summary and target sysid.
func describe(f *mavlink.Frame) (string, int) {
	switch f.MsgID {
	case mavlink.MsgCommandLong:
		p := pad(f.Payload, 33)
		return mavlink.CmdName(binary.LittleEndian.Uint16(p[28:30])), int(p[30])
	case mavlink.MsgCommandInt:
		p := pad(f.Payload, 35)
		return mavlink.CmdName(binary.LittleEndian.Uint16(p[28:30])), int(p[30])
	case mavlink.MsgParamSet:
		p := pad(f.Payload, 23)
		name := strings.TrimRight(string(p[6:22]), "\x00")
		val := math.Float32frombits(binary.LittleEndian.Uint32(p[0:4]))
		return fmt.Sprintf("%s = %g", printable(name), val), int(p[4])
	case mavlink.MsgSetMode:
		p := pad(f.Payload, 6)
		return fmt.Sprintf("custom_mode=%d", binary.LittleEndian.Uint32(p[0:4])), int(p[4])
	case mavlink.MsgMissionCount:
		p := pad(f.Payload, 4)
		return fmt.Sprintf("count=%d", binary.LittleEndian.Uint16(p[0:2])), int(p[2])
	case mavlink.MsgMissionClearAll:
		p := pad(f.Payload, 2)
		return "", int(p[0])
	}
	return "", -1
}

func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r > 0x7e {
			return '?'
		}
		return r
	}, s)
}
