package kerberos

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
)

func TestLoadCertKeyPEM(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"}}
	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certPath := filepath.Join(dir, "c.pem")
	os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}), 0600)

	// PKCS#1 and PKCS#8 key encodings must both load.
	for name, der := range map[string][]byte{
		"pkcs1": x509.MarshalPKCS1PrivateKey(key),
		"pkcs8": mustPKCS8(t, key),
	} {
		keyPath := filepath.Join(dir, name+".key")
		os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0600)
		priv, gotDER, err := loadCertKeyPEM(certPath, keyPath)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !priv.PublicKey.Equal(&key.PublicKey) {
			t.Errorf("%s: key mismatch", name)
		}
		if string(gotDER) != string(certDER) {
			t.Errorf("%s: cert DER mismatch", name)
		}
	}

	// A non-RSA / garbage key is rejected, not panicked on.
	bad := filepath.Join(dir, "bad.key")
	os.WriteFile(bad, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("nope")}), 0600)
	if _, _, err := loadCertKeyPEM(certPath, bad); err == nil {
		t.Error("expected error on garbage key")
	}
}

func mustPKCS8(t *testing.T, k *rsa.PrivateKey) []byte {
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return der
}
