package kerberos

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"strings"

	mtkrb "github.com/TheManticoreProject/Manticore/network/kerberos/v5"
)

// PKINITToCCache authenticates with a certificate (PKINIT) to obtain a TGT and
// writes it to ccachePath. cert/key are PEM files (as certipy's -nokey/-nocert
// export or `openssl pkcs12` produce). realm, username and kdcHost locate the
// identity and KDC; the TGT request is an AS-REQ to the KDC, so an IP kdcHost is
// fine. The resulting ccache can then drive any Kerberos auth (pass-the-ticket).
func PKINITToCCache(certPath, keyPath, realm, username, kdcHost, ccachePath string) error {
	priv, certDER, err := loadCertKeyPEM(certPath, keyPath)
	if err != nil {
		return err
	}
	kc := mtkrb.NewClient(username, strings.ToUpper(realm), kdcHost)
	defer kc.Destroy()
	kc.WithPKINIT(priv, certDER)
	if err := kc.GetTGT(); err != nil {
		return fmt.Errorf("PKINIT get TGT: %w", err)
	}
	cc, err := kc.ExportTGTCCache()
	if err != nil {
		return fmt.Errorf("export ccache: %w", err)
	}
	data, err := cc.Marshal()
	if err != nil {
		return fmt.Errorf("marshal ccache: %w", err)
	}
	if err := os.WriteFile(ccachePath, data, 0o600); err != nil {
		return fmt.Errorf("write %s: %w", ccachePath, err)
	}
	return nil
}

// loadCertKeyPEM reads a PEM certificate and its RSA private key (PKCS#1 or
// PKCS#8), returning the key and the certificate in DER form for WithPKINIT.
func loadCertKeyPEM(certPath, keyPath string) (*rsa.PrivateKey, []byte, error) {
	certDER, err := firstPEMBlock(certPath, "CERTIFICATE")
	if err != nil {
		return nil, nil, fmt.Errorf("certificate: %w", err)
	}
	if _, err := x509.ParseCertificate(certDER); err != nil {
		return nil, nil, fmt.Errorf("certificate: %w", err)
	}
	keyDER, err := firstPEMBlock(keyPath, "")
	if err != nil {
		return nil, nil, fmt.Errorf("private key: %w", err)
	}
	priv, err := parseRSAKey(keyDER)
	if err != nil {
		return nil, nil, fmt.Errorf("private key: %w", err)
	}
	return priv, certDER, nil
}

// firstPEMBlock returns the DER bytes of the first PEM block in path; wantType,
// when set, requires that block type.
func firstPEMBlock(path, wantType string) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, fmt.Errorf("no PEM block in %s", path)
	}
	if wantType != "" && block.Type != wantType {
		return nil, fmt.Errorf("expected %s, got %s in %s", wantType, block.Type, path)
	}
	return block.Bytes, nil
}

// parseRSAKey accepts a PKCS#1 or PKCS#8 RSA private key in DER form.
func parseRSAKey(der []byte) (*rsa.PrivateKey, error) {
	if k, err := x509.ParsePKCS1PrivateKey(der); err == nil {
		return k, nil
	}
	k, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, fmt.Errorf("not a PKCS#1 or PKCS#8 key: %w", err)
	}
	rk, ok := k.(*rsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("key is %T, want RSA", k)
	}
	return rk, nil
}
