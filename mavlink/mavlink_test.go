package mavlink

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"math"
	"testing"
)

// Produced by pymavlink 2.4.50: COMMAND_LONG(ARM) from 255/190, link 3,
// timestamp 123456789, key = SHA-256("drakon-test-passphrase").
const pymavlinkSigned = "fd20010000ffbe4c00000000803f0000000000000000000000000000000000000000000000009001010149d00315cd5b0700007a8333454acf"

func testKey() []byte { k := sha256.Sum256([]byte("drakon-test-passphrase")); return k[:] }

func TestMatchesPymavlink(t *testing.T) {
	want, _ := hex.DecodeString(pymavlinkSigned)
	f, n, err := Decode(want)
	if err != nil || n != len(want) {
		t.Fatalf("decode: %v n=%d", err, n)
	}
	if !f.CRCChecked || !f.SignedBy(testKey()) || f.Timestamp != 123456789 || f.LinkID != 3 || f.Name() != "COMMAND_LONG" {
		t.Fatalf("decoded frame wrong: %+v", f)
	}
	// Re-encode independently and compare byte for byte.
	p := make([]byte, 33)
	binary.LittleEndian.PutUint32(p[0:], math.Float32bits(1))
	binary.LittleEndian.PutUint16(p[28:], 400)
	p[30], p[31] = 1, 1
	got, err := Encode(Frame{SysID: 255, CompID: 190, MsgID: MsgCommandLong, Payload: p}, testKey(), 3, 123456789)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("encode differs from pymavlink:\n got %x\nwant %x", got, want)
	}
}

func TestRejectsTamperAndWrongKey(t *testing.T) {
	b, _ := hex.DecodeString(pymavlinkSigned)
	f, _, _ := Decode(b)
	if f.SignedBy(bytes.Repeat([]byte{1}, KeySize)) || f.SignedBy(testKey()[:31]) {
		t.Fatal("verified under the wrong key")
	}
	b[len(b)-1] ^= 1 // flip a signature bit
	f, _, _ = Decode(b)
	if f.SignedBy(testKey()) {
		t.Fatal("tampered signature verified")
	}
	b2, _ := hex.DecodeString(pymavlinkSigned)
	b2[12] ^= 1 // payload bit: CRC must catch it
	if _, _, err := Decode(b2); err != ErrBadCRC {
		t.Fatalf("payload tamper: %v", err)
	}
	if CmdName(400) != "MAV_CMD_COMPONENT_ARM_DISARM" || CmdName(65000) != "MAV_CMD_65000" {
		t.Fatal("command names")
	}
}

func FuzzDecode(f *testing.F) {
	b, _ := hex.DecodeString(pymavlinkSigned)
	f.Add(b)
	f.Add([]byte{0xFD, 0xFF, 0x01})
	f.Fuzz(func(t *testing.T, data []byte) {
		fr, n, err := Decode(data)
		if n < 0 || n > len(data) {
			t.Fatalf("consumed %d of %d", n, len(data))
		}
		if err == nil && fr.SignedBy(testKey()) && fr.SignedBy(bytes.Repeat([]byte{2}, KeySize)) {
			t.Fatal("verified under two keys")
		}
	})
}
