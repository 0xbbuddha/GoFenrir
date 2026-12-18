package secrets

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/rc4"
	"encoding/binary"
	"encoding/hex"
	"testing"
)

// encryptUserHashAES mirrors impacket __encryptHash (new style) so we can
// round-trip against decryptUserHash and prove the AES+DES chain end to end.
func encryptUserHashAES(rid uint32, hbk, salt, nt []byte) []byte {
	k1, k2 := deriveRIDKeys(rid)
	c1, _ := des.NewCipher(k1)
	c2, _ := des.NewCipher(k2)
	desWrapped := make([]byte, 16)
	c1.Encrypt(desWrapped[:8], nt[:8])
	c2.Encrypt(desWrapped[8:], nt[8:])

	block, _ := aes.NewCipher(hbk[:16])
	enc := make([]byte, 16)
	cipher.NewCBCEncrypter(block, salt).CryptBlocks(enc, desWrapped)
	return enc // 16 bytes
}

// encryptUserHashRC4 mirrors impacket __encryptHash (old style).
func encryptUserHashRC4(rid uint32, hbk, nt []byte) []byte {
	k1, k2 := deriveRIDKeys(rid)
	c1, _ := des.NewCipher(k1)
	c2, _ := des.NewCipher(k2)
	desWrapped := make([]byte, 16)
	c1.Encrypt(desWrapped[:8], nt[:8])
	c2.Encrypt(desWrapped[8:], nt[8:])

	rc4Key := md5sum(hbk[:16], le32bytes(rid), []byte("NTPASSWORD\x00"))
	c, _ := rc4.NewCipher(rc4Key)
	out := make([]byte, 16)
	c.XORKeyStream(out, desWrapped)
	return out
}

// buildV constructs a minimal USER_ACCOUNT_V with a name and an NT hash blob at
// the offsets decryptUserHash reads, so we can test parsing + decryption.
func buildV(name string, hashBlob []byte) []byte {
	data := []byte{}
	nameOff := len(data)
	for _, r := range name {
		data = append(data, byte(r), 0) // UTF-16LE
	}
	nameLen := len(data) - nameOff
	ntOff := len(data)
	data = append(data, hashBlob...)

	v := make([]byte, vDataStart+len(data))
	binary.LittleEndian.PutUint32(v[vNameOffset:], uint32(nameOff))
	binary.LittleEndian.PutUint32(v[vNameLength:], uint32(nameLen))
	binary.LittleEndian.PutUint32(v[vNTHashOffset:], uint32(ntOff))
	binary.LittleEndian.PutUint32(v[vNTHashLength:], uint32(len(hashBlob)))
	copy(v[vDataStart:], data)
	return v
}

func TestDecryptUserHashAES(t *testing.T) {
	rid := uint32(1001)
	hbk := bytes.Repeat([]byte{0x11}, 16)
	salt := bytes.Repeat([]byte{0x22}, 16)
	nt, _ := hex.DecodeString("8846f7eaee8fb117ad06bdd830b7586c") // NT("password")

	enc := encryptUserHashAES(rid, hbk, salt, nt)
	// SAM_HASH_AES: PekID(2) Revision(2) DataOffset(4) Salt(16) Hash(:)
	blob := []byte{0, 0, 0x02, 0, 0, 0, 0, 0}
	blob = append(blob, salt...)
	blob = append(blob, enc...)

	v := buildV("admin", blob)
	got, err := decryptUserHash(v, rid, hbk)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	if got != "8846f7eaee8fb117ad06bdd830b7586c" {
		t.Errorf("AES round-trip: got %s", got)
	}
	if name := userName(v); name != "admin" {
		t.Errorf("name: got %q", name)
	}
}

func TestDecryptUserHashRC4(t *testing.T) {
	rid := uint32(500)
	hbk := bytes.Repeat([]byte{0x33}, 16)
	nt, _ := hex.DecodeString("31d6cfe0d16ae931b73c59d7e0c089c0") // NT("")

	enc := encryptUserHashRC4(rid, hbk, nt)
	// SAM_HASH: PekID(2) Revision(2)=0x0001 Hash(16)
	blob := []byte{0, 0, 0x01, 0}
	blob = append(blob, enc...)

	v := buildV("Guest", blob)
	got, err := decryptUserHash(v, rid, hbk)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	if got != "31d6cfe0d16ae931b73c59d7e0c089c0" {
		t.Errorf("RC4 round-trip: got %s", got)
	}
}

func TestDeriveRIDKeysStable(t *testing.T) {
	// Regression guard for the RID->DES key derivation + transformKey bit math.
	k1, k2 := deriveRIDKeys(500)
	if hex.EncodeToString(k1) != "f40040000ea00400" || hex.EncodeToString(k2) != "007a00200006d002" {
		t.Errorf("deriveRIDKeys(500) changed: %s %s", hex.EncodeToString(k1), hex.EncodeToString(k2))
	}
}
