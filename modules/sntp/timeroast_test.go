package sntp

import (
	"encoding/binary"
	"encoding/hex"
	"testing"
)

func TestBuildQuery(t *testing.T) {
	q := BuildQuery(1337, false)
	if len(q) != 68 {
		t.Fatalf("query len = %d, want 68", len(q))
	}
	prefix, _ := hex.DecodeString(ntpPrefix)
	if string(q[:48]) != string(prefix) {
		t.Errorf("first 48 bytes are not the NTP prefix")
	}
	if got := binary.LittleEndian.Uint32(q[48:52]); got != 1337 {
		t.Errorf("key id = %d, want 1337", got)
	}
	// --old-pwd sets bit 31 of the key identifier.
	if got := binary.LittleEndian.Uint32(BuildQuery(1337, true)[48:52]); got != 1337^(1<<31) {
		t.Errorf("old-pwd key id = %d, want %d", got, uint32(1337)^(1<<31))
	}
}

func TestParseReply(t *testing.T) {
	reply := make([]byte, 68)
	for i := range reply[:48] {
		reply[i] = byte(i) // salt
	}
	binary.LittleEndian.PutUint32(reply[48:52], 1000)
	for i := 52; i < 68; i++ {
		reply[i] = 0xab // md5
	}
	r, ok := ParseReply(reply, false)
	if !ok || r.RID != 1000 {
		t.Fatalf("ParseReply ok=%v rid=%d, want true/1000", ok, r.RID)
	}
	want := "1000:$sntp-ms$abababababababababababababababab$" + hex.EncodeToString(reply[:48])
	if r.Hash != want {
		t.Errorf("hash line =\n %q\nwant\n %q", r.Hash, want)
	}
	if _, ok := ParseReply(make([]byte, 67), false); ok {
		t.Errorf("a 67-byte reply must be rejected")
	}
}
