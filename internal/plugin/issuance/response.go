package issuance

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"strings"

	"github.com/otpki/otpki-vault/internal/plugin/otpki"
)

// ResponseOptions selects certificate and private key response encodings.
type ResponseOptions struct {
	Format           string
	PrivateKeyFormat string
	RemoveRoots      bool
}

// FormatResponse encodes issued material for the Vault response.
func FormatResponse(issued *otpki.IssuedCertificate, keyType string, options ResponseOptions) (map[string]any, error) {
	keyBlock, _ := pem.Decode([]byte(issued.PrivateKey))
	if keyBlock == nil {
		return nil, fmt.Errorf("invalid issued private key PEM")
	}
	if options.PrivateKeyFormat == "der" {
		key, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
		if err != nil {
			return nil, err
		}
		switch key := key.(type) {
		case *rsa.PrivateKey:
			keyBlock = &pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}
		case *ecdsa.PrivateKey:
			der, err := x509.MarshalECPrivateKey(key)
			if err != nil {
				return nil, err
			}
			keyBlock = &pem.Block{Type: "EC PRIVATE KEY", Bytes: der}
		}
	}
	encode := func(value string) (string, error) {
		if options.Format != "der" {
			return value, nil
		}
		block, _ := pem.Decode([]byte(value))
		if block == nil {
			return "", fmt.Errorf("invalid certificate PEM")
		}
		return base64.StdEncoding.EncodeToString(block.Bytes), nil
	}
	certificate, err := encode(issued.Certificate)
	if err != nil {
		return nil, err
	}
	privateKey := string(pem.EncodeToMemory(keyBlock))
	if options.Format == "der" {
		privateKey = base64.StdEncoding.EncodeToString(keyBlock.Bytes)
	}
	issuingCA := ""
	chain := make([]string, 0, len(issued.CAChain))
	var bundle strings.Builder
	for i, value := range issued.CAChain {
		encoded, err := encode(value)
		if err != nil {
			return nil, err
		}
		if i == 0 {
			issuingCA = encoded
		}
		block, _ := pem.Decode([]byte(value))
		if block == nil {
			return nil, fmt.Errorf("invalid CA certificate PEM")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		root := bytes.Equal(cert.RawIssuer, cert.RawSubject) && cert.CheckSignatureFrom(cert) == nil
		if !options.RemoveRoots || !root {
			chain = append(chain, encoded)
		}
		if !root {
			bundle.WriteString(value)
		}
	}
	if options.Format == "pem_bundle" {
		certificate = privateKey + issued.Certificate + bundle.String()
	}
	return map[string]any{
		"certificate": certificate, "private_key": privateKey, "private_key_type": keyType,
		"issuing_ca": issuingCA, "ca_chain": chain,
		"serial_number": issued.SerialNumber, "expiration": issued.Expiration,
	}, nil
}
