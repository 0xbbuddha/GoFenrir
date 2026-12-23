package enumeration

import (
	"net"
	"testing"

	msdnsp "github.com/TheManticoreProject/Manticore/windows/protocols/ms-dnsp"
)

// buildBlob marshals a DNS_RECORD of the given type carrying payload, the same
// on-wire format AD stores in the dnsRecord attribute.
func buildBlob(t *testing.T, typ msdnsp.RecordType, payload interface{ Marshal() ([]byte, error) }) []byte {
	t.Helper()
	rec := msdnsp.NewDNS_RECORD()
	rec.Type = typ
	if err := rec.SetData(payload); err != nil {
		t.Fatalf("SetData: %v", err)
	}
	blob, err := rec.Marshal()
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	return blob
}

func TestDecodeDNSRecordA(t *testing.T) {
	var a msdnsp.DNS_RPC_RECORD_A
	if err := a.SetIPv4(net.ParseIP("10.1.10.11")); err != nil {
		t.Fatal(err)
	}
	rec, ok := decodeDNSRecord(buildBlob(t, msdnsp.DNS_TYPE_A, &a))
	if !ok || rec.Type != "A" || rec.Value != "10.1.10.11" {
		t.Errorf("A record: got (%q,%q) ok=%v, want (A,10.1.10.11)", rec.Type, rec.Value, ok)
	}
	if !rec.IsIP() {
		t.Error("A record should report IsIP")
	}
}

func TestDecodeDNSRecordAAAA(t *testing.T) {
	var a msdnsp.DNS_RPC_RECORD_AAAA
	if err := a.SetIPv6(net.ParseIP("fe80::1")); err != nil {
		t.Fatal(err)
	}
	rec, ok := decodeDNSRecord(buildBlob(t, msdnsp.DNS_TYPE_AAAA, &a))
	if !ok || rec.Type != "AAAA" || net.ParseIP(rec.Value) == nil {
		t.Errorf("AAAA record: got (%q,%q) ok=%v", rec.Type, rec.Value, ok)
	}
}

func TestDecodeDNSRecordMalformed(t *testing.T) {
	if _, ok := decodeDNSRecord([]byte{0x01, 0x02}); ok {
		t.Error("a truncated blob should not decode")
	}
}
