// Package mavlink implements the MAVLink 2 pieces needed for link forensics:
// framing, the X.25 CRC, and message-signature checks.
//
// Spec: https://mavlink.io/en/guide/serialization.html and
// https://mavlink.io/en/guide/message_signing.html
package mavlink

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"time"
)

// Wire constants.
const (
	STX          = 0xFD // MAVLink 2 start byte
	STXv1        = 0xFE // MAVLink 1 start byte
	FlagSigned   = 0x01
	KeySize      = 32
	headerLen    = 10
	checksumLen  = 2
	signatureLen = 13 // link_id(1) + timestamp(6) + signature(6)
	maxPayload   = 255
	maxTS48      = 1<<48 - 1
	maxMsgID     = 1<<24 - 1
)

// Epoch is the MAVLink signing epoch; timestamps count 10 µs units from it.
var Epoch = time.Date(2015, 1, 1, 0, 0, 0, 0, time.UTC)

// Timestamp converts t to a 48-bit signing timestamp.
func Timestamp(t time.Time) uint64 {
	d := t.Sub(Epoch)
	if d < 0 {
		return 0
	}
	return uint64(d/(10*time.Microsecond)) & maxTS48
}

// TimeOf converts a signing timestamp back to wall-clock time.
func TimeOf(ts uint64) time.Time {
	ts &= maxTS48                                                      // signing timestamps are 48-bit, so this always fits in int64
	return Epoch.Add(time.Duration(int64(ts)) * 10 * time.Microsecond) // #nosec G115 -- masked to 48 bits above
}

// Frame is a decoded MAVLink 2 frame.
type Frame struct {
	IncompatFlags byte
	CompatFlags   byte
	Seq           byte
	SysID         byte
	CompID        byte
	MsgID         uint32
	Payload       []byte // as on the wire (MAVLink 2 trims trailing zeros)
	LinkID        byte
	Timestamp     uint64
	Signature     [6]byte
	CRCChecked    bool // false when the message id is not in the dialect table
	raw           []byte
}

// Signed reports whether the frame carries a signature.
func (f *Frame) Signed() bool { return f.IncompatFlags&FlagSigned != 0 }

// Name returns the message name, or "MSG_<id>" when unknown.
func (f *Frame) Name() string { return MsgName(f.MsgID) }

// MsgName returns a message name, or "MSG_<id>" when unknown.
func MsgName(id uint32) string {
	if n, ok := msgNames[id]; ok {
		return n
	}
	return fmt.Sprintf("MSG_%d", id)
}

// CmdName returns a MAV_CMD name, or "MAV_CMD_<n>" when unknown.
func CmdName(c uint16) string {
	if n, ok := cmdNames[c]; ok {
		return n
	}
	return fmt.Sprintf("MAV_CMD_%d", c)
}

// CRCExtra returns the dialect CRC_EXTRA for a message id.
func CRCExtra(id uint32) (byte, bool) {
	c, ok := crcExtras[id]
	return c, ok
}

func crcAccumulate(b byte, crc uint16) uint16 {
	tmp := b ^ byte(crc&0xff)
	tmp ^= tmp << 4
	return (crc >> 8) ^ (uint16(tmp) << 8) ^ (uint16(tmp) << 3) ^ (uint16(tmp) >> 4)
}

func checksum(data []byte, extra byte) uint16 {
	crc := uint16(0xffff)
	for _, b := range data {
		crc = crcAccumulate(b, crc)
	}
	return crcAccumulate(extra, crc)
}

// Decode errors.
var (
	ErrShort     = errors.New("mavlink: short or truncated frame")
	ErrNotV2     = errors.New("mavlink: not a MAVLink 2 frame")
	ErrBadCRC    = errors.New("mavlink: bad CRC")
	errTooLarge  = errors.New("mavlink: payload too large")
	errBadMsgID  = errors.New("mavlink: message id exceeds 24 bits")
	errKeyLength = fmt.Errorf("mavlink: signing key must be %d bytes", KeySize)
)

// Decode parses one MAVLink 2 frame at the start of data and returns the
// number of bytes it occupies. The CRC is checked for every message id in the
// dialect table; unknown ids are accepted with CRCChecked=false (a signature,
// when present, still authenticates the whole frame).
func Decode(data []byte) (*Frame, int, error) {
	if len(data) < headerLen+checksumLen {
		return nil, 0, ErrShort
	}
	if data[0] != STX {
		return nil, 0, ErrNotV2
	}
	plen := int(data[1])
	total := headerLen + plen + checksumLen
	if data[2]&FlagSigned != 0 {
		total += signatureLen
	}
	if len(data) < total {
		return nil, 0, ErrShort
	}
	f := &Frame{IncompatFlags: data[2], CompatFlags: data[3], Seq: data[4], SysID: data[5], CompID: data[6],
		MsgID: uint32(data[7]) | uint32(data[8])<<8 | uint32(data[9])<<16}
	end := headerLen + plen
	if extra, ok := crcExtras[f.MsgID]; ok {
		if checksum(data[1:end], extra) != binary.LittleEndian.Uint16(data[end:]) {
			return nil, total, ErrBadCRC
		}
		f.CRCChecked = true
	}
	f.Payload = append([]byte(nil), data[headerLen:end]...)
	if f.Signed() {
		s := data[end+checksumLen : total]
		f.LinkID = s[0]
		f.Timestamp = uint64(s[1]) | uint64(s[2])<<8 | uint64(s[3])<<16 | uint64(s[4])<<24 | uint64(s[5])<<32 | uint64(s[6])<<40
		copy(f.Signature[:], s[7:13])
	}
	f.raw = append([]byte(nil), data[:total]...)
	return f, total, nil
}

func signature(key, msg []byte) [6]byte {
	h := sha256.New()
	h.Write(key)
	h.Write(msg)
	var out [6]byte
	copy(out[:], h.Sum(nil))
	return out
}

// SignedBy reports whether f's signature was made with key:
// SHA-256(key || frame up to and including the timestamp)[:6].
func (f *Frame) SignedBy(key []byte) bool {
	if !f.Signed() || len(key) != KeySize || len(f.raw) < signatureLen {
		return false
	}
	want := signature(key, f.raw[:len(f.raw)-6])
	return hmac.Equal(want[:], f.Signature[:])
}

// Encode serialises a frame, signing it when key is non-nil. Used by tests
// and the demo generator; the analyser itself only decodes.
func Encode(f Frame, key []byte, linkID byte, ts uint64) ([]byte, error) {
	extra, ok := crcExtras[f.MsgID]
	if !ok {
		return nil, fmt.Errorf("mavlink: unknown message id %d", f.MsgID)
	}
	if f.MsgID > maxMsgID {
		return nil, errBadMsgID
	}
	p := f.Payload
	for len(p) > 1 && p[len(p)-1] == 0 {
		p = p[:len(p)-1]
	}
	if len(p) > maxPayload {
		return nil, errTooLarge
	}
	flags := f.IncompatFlags &^ FlagSigned
	if key != nil {
		if len(key) != KeySize {
			return nil, errKeyLength
		}
		flags |= FlagSigned
	}
	// Lengths and ids are range-checked above (payload <= 255, id < 2^24).
	id := binary.LittleEndian.AppendUint32(nil, f.MsgID)
	buf := []byte{STX, uint8(len(p)), flags, f.CompatFlags, f.Seq, f.SysID, f.CompID, id[0], id[1], id[2]} // #nosec G115 -- len(p) <= 255 checked above
	buf = append(buf, p...)
	buf = binary.LittleEndian.AppendUint16(buf, checksum(buf[1:], extra))
	if key == nil {
		return buf, nil
	}
	buf = append(buf, linkID)
	t := binary.LittleEndian.AppendUint64(nil, ts&maxTS48)
	buf = append(buf, t[:6]...)
	sig := signature(key, buf)
	return append(buf, sig[:]...), nil
}

// Message ids the analyser inspects.
const (
	MsgHeartbeat         = 0
	MsgSetMode           = 11
	MsgParamSet          = 23
	MsgMissionItem       = 39
	MsgMissionCount      = 44
	MsgMissionClearAll   = 45
	MsgManualControl     = 69
	MsgRCOverride        = 70
	MsgMissionItemInt    = 73
	MsgCommandInt        = 75
	MsgCommandLong       = 76
	MsgSetPosTargetLocal = 84
	MsgSetPosTargetGlob  = 86
	MsgFileTransfer      = 110
	MsgSetHomePosition   = 243
	MsgSetupSigning      = 256
)

// ControlMessages change what a vehicle does. Unsigned ones on a signed link
// are the main injection signal.
var ControlMessages = map[uint32]bool{
	MsgSetMode: true, MsgParamSet: true, MsgMissionItem: true, MsgMissionCount: true, MsgMissionClearAll: true,
	MsgManualControl: true, MsgRCOverride: true, MsgMissionItemInt: true, MsgCommandInt: true, MsgCommandLong: true,
	MsgSetPosTargetLocal: true, MsgSetPosTargetGlob: true, MsgFileTransfer: true, MsgSetHomePosition: true,
}
