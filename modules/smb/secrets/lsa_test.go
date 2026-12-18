package secrets

import (
	"bytes"
	"crypto/aes"
	"encoding/binary"
	"encoding/hex"
	"testing"
)

// encryptLSABlob builds an LSA_SECRET record (Vista/AES) around secret so we can
// round-trip against decryptLSABlob.
func encryptLSABlob(key, secret []byte) []byte {
	// LSA_SECRET_BLOB plaintext: Length(4) Unknown(12) Secret(Length), 16-padded.
	blob := make([]byte, 16)
	binary.LittleEndian.PutUint32(blob, uint32(len(secret)))
	blob = append(blob, secret...)
	if rem := len(blob) % 16; rem != 0 {
		blob = append(blob, make([]byte, 16-rem)...)
	}

	salt := bytes.Repeat([]byte{0xAB}, 32)
	tmpKey := sha256Rounds(key, salt)

	block, _ := aes.NewCipher(tmpKey)
	enc := make([]byte, len(blob))
	for i := 0; i < len(blob); i += 16 {
		block.Encrypt(enc[i:i+16], blob[i:i+16])
	}

	rec := make([]byte, 28) // LSA_SECRET header (version/enckeyid/alg/flags)
	rec = append(rec, salt...)
	rec = append(rec, enc...)
	return rec
}

func TestDecryptLSABlobRoundTrip(t *testing.T) {
	key := bytes.Repeat([]byte{0x5A}, 32)
	secret := []byte("super-secret-machine-password-bytes!!")

	rec := encryptLSABlob(key, secret)
	got, err := decryptLSABlob(key, rec)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	if !bytes.Equal(got, secret) {
		t.Errorf("round-trip mismatch:\n got %q\nwant %q", got, secret)
	}
}

func TestMD4Empty(t *testing.T) {
	// NT hash of an empty password is MD4 of zero bytes.
	if got := hex.EncodeToString(md4hash(nil)); got != "31d6cfe0d16ae931b73c59d7e0c089c0" {
		t.Errorf("md4hash(empty) = %s", got)
	}
}
