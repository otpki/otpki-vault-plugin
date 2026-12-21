package otpki

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"strings"
)

// KeyConfig specifies the key generated for certificates issued by a role.
type KeyConfig struct {
	KeyType      string `json:"key_type"`
	KeyBits      int    `json:"key_bits"`
	ParameterSet string `json:"parameter_set,omitempty"`
}

// Validate applies defaults and checks supported key types and sizes.
func (c *KeyConfig) Validate() error {
	if c.KeyType == "" {
		c.KeyType = "rsa"
	}
	switch c.KeyType {
	case "rsa":
		if c.KeyBits == 0 {
			c.KeyBits = 2048
		}
		switch c.KeyBits {
		case 2048, 3072, 4096, 8192:
			return nil
		default:
			return fmt.Errorf("RSA key_bits must be 2048, 3072, 4096, or 8192")
		}
	case "ec":
		if c.KeyBits == 0 {
			c.KeyBits = 256
		}
		switch c.KeyBits {
		case 256, 384, 521:
			return nil
		default:
			return fmt.Errorf("EC key_bits must be 256, 384, or 521")
		}
	case "ed25519":
		c.KeyBits = 0
		return nil
	case "ml-dsa":
		c.KeyBits = 0
		if c.ParameterSet == "" {
			c.ParameterSet = "ml-dsa-44"
		}
		switch c.ParameterSet {
		case "ml-dsa-44", "ml-dsa-65", "ml-dsa-87":
			return nil
		default:
			return fmt.Errorf("parameter_set must be ml-dsa-44, ml-dsa-65, or ml-dsa-87")
		}
	case "any":
		c.KeyBits = 0
		c.ParameterSet = ""
		return nil
	default:
		return fmt.Errorf("key_type must be rsa, ec, ed25519, ml-dsa, or any")
	}
}

func (c *KeyConfig) generate() (crypto.Signer, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	switch c.KeyType {
	case "any":
		return nil, fmt.Errorf("key_type=any supports signing CSRs only; use a concrete key_type for issuance")
	case "ml-dsa":
		params := mldsa.MLDSA44()
		switch c.ParameterSet {
		case "ml-dsa-65":
			params = mldsa.MLDSA65()
		case "ml-dsa-87":
			params = mldsa.MLDSA87()
		}
		return mldsa.GenerateKey(params)
	case "rsa":
		return rsa.GenerateKey(rand.Reader, c.KeyBits)
	case "ec":
		curve := elliptic.P256()
		switch c.KeyBits {
		case 384:
			curve = elliptic.P384()
		case 521:
			curve = elliptic.P521()
		}
		return ecdsa.GenerateKey(curve, rand.Reader)
	default: // Validated Ed25519 configuration.
		_, key, err := ed25519.GenerateKey(rand.Reader)
		return key, err
	}
}

// CheckPublicKey checks a CSR key against the role's type and minimum size.
func (c *KeyConfig) CheckPublicKey(publicKey crypto.PublicKey) error {
	if err := c.Validate(); err != nil {
		return err
	}
	switch key := publicKey.(type) {
	case *rsa.PublicKey:
		if (c.KeyType == "rsa" && key.N.BitLen() >= c.KeyBits) || (c.KeyType == "any" && key.N.BitLen() >= 2048) {
			return nil
		}
	case *ecdsa.PublicKey:
		if (c.KeyType == "ec" && key.Curve.Params().BitSize >= c.KeyBits) || (c.KeyType == "any" && key.Curve.Params().BitSize >= 224) {
			return nil
		}
	case ed25519.PublicKey:
		if c.KeyType == "ed25519" || c.KeyType == "any" {
			return nil
		}
	case *mldsa.PublicKey:
		if c.KeyType == "any" || (c.KeyType == "ml-dsa" && strings.ToLower(key.Parameters().String()) == c.ParameterSet) {
			return nil
		}
	}
	return fmt.Errorf("CSR public key must match role key_type=%s, minimum key_bits=%d, and parameter_set=%s", c.KeyType, c.KeyBits, c.ParameterSet)
}
