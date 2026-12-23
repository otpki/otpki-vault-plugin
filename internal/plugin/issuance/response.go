package issuance

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"strings"

	"github.com/otpki/otpki-vault/internal/plugin/otpki"
)

type ResponseOptions struct {
	Format            string
	PrivateKeyFormat  string
	RemoveRoots       bool
	IncludePrivateKey bool
}

func FormatResponse(issued *otpki.IssuedCertificate, options ResponseOptions) (map[string]any, error) {
	var privateKey formattedPrivateKey
	if options.IncludePrivateKey {
		var err error
		privateKey, err = formatPrivateKey(issued.PrivateKey, options)
		if err != nil {
			return nil, err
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
		certificate = privateKey.Bundle + issued.Certificate + bundle.String()
	}
	result := map[string]any{
		"certificate": certificate,
		"issuing_ca":  issuingCA, "ca_chain": chain,
		"serial_number": issued.SerialNumber, "expiration": issued.Expiration,
	}
	if options.IncludePrivateKey {
		result["private_key"] = privateKey.Value
		result["private_key_type"] = privateKey.Type
	}
	return result, nil
}
