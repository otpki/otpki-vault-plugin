package issuance

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
)

type formattedPrivateKey struct {
	Value  string
	Bundle string
	Type   string
}

func formatPrivateKey(key crypto.Signer, options ResponseOptions) (formattedPrivateKey, error) {
	var result formattedPrivateKey
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return result, err
	}
	block := &pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}
	result.Value = string(pem.EncodeToMemory(block))
	switch key := key.(type) {
	case *rsa.PrivateKey:
		result.Type = "rsa"
		block = &pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}
	case *ecdsa.PrivateKey:
		result.Type = "ec"
		der, err := x509.MarshalECPrivateKey(key)
		if err != nil {
			return result, err
		}
		block = &pem.Block{Type: "EC PRIVATE KEY", Bytes: der}
	case ed25519.PrivateKey:
		result.Type = "ed25519"
	case *mldsa.PrivateKey:
		result.Type = "ml-dsa"
	default:
		return result, fmt.Errorf("unsupported private key type %T", key)
	}
	result.Bundle = string(pem.EncodeToMemory(block))
	if options.PrivateKeyFormat == "der" {
		result.Value = result.Bundle
		if options.Format == "der" {
			result.Value = base64.StdEncoding.EncodeToString(block.Bytes)
		}
	}
	return result, nil
}
