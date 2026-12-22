package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"time"

	ca "github.com/otpki/otpki-vault/gen/otpki/common/core/certificate_authority/v1"
	cp "github.com/otpki/otpki-vault/gen/otpki/common/core/certificate_profile/v1"
	eep "github.com/otpki/otpki-vault/gen/otpki/common/core/end_entity_profile/v1"
	key "github.com/otpki/otpki-vault/gen/otpki/common/core/key/v1"
	ksc "github.com/otpki/otpki-vault/gen/otpki/common/core/key_storage_config/v1"
	x509 "github.com/otpki/otpki-vault/gen/otpki/common/x509/v1"
	cav1 "github.com/otpki/otpki-vault/gen/otpki/public/issuance/certificate_authority/v1"
	cpv1 "github.com/otpki/otpki-vault/gen/otpki/public/issuance/certificate_profile/v1"
	eepv1 "github.com/otpki/otpki-vault/gen/otpki/public/issuance/end_entity_profile/v1"
	keyv1 "github.com/otpki/otpki-vault/gen/otpki/public/issuance/key/v1"
	kscv1 "github.com/otpki/otpki-vault/gen/otpki/public/issuance/key_storage_config/v1"
	providerx509 "github.com/otpki/otpki-vault/gen/otpki/public/plugin/certificate_authority/x509/v1"
	"github.com/otpki/otpki-vault/scripts/helpers"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	env, err := helpers.ReadEnv()
	if err != nil {
		return err
	}
	skipVerify, err := strconv.ParseBool(env("OTPKI_TLS_SKIP_VERIFY", "true"))
	if err != nil {
		return fmt.Errorf("OTPKI_TLS_SKIP_VERIFY: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	c, err := helpers.NewClient(ctx, helpers.Config{
		Endpoint:      env("OTPKI_ENDPOINT", "https://pki.localhost:8443"),
		TokenURL:      env("OTPKI_TOKEN_URL", "https://pki.localhost:8443/kc/realms/otpki/protocol/openid-connect/token"),
		ClientID:      env("OTPKI_CLIENT_ID", "otpki-service"),
		ClientSecret:  env("OTPKI_CLIENT_SECRET", "dev-service-secret-change-me"),
		TLSSkipVerify: skipVerify,
	})
	if err != nil {
		return err
	}
	defer c.Close()

	keystore, err := c.CreateKeyStorageConfig(ctx, &kscv1.CreateKeyStorageConfigRequest{
		Config: &ksc.KeyStorageConfig{Name: "local-softdb", KeyDriverType: "softdbkms"},
	})
	if err != nil {
		return fmt.Errorf("create keystore: %w", err)
	}
	fmt.Fprintln(os.Stderr, "Created local-softdb:", keystore.GetId())
	rootKey, err := c.CreateKey(ctx, &keyv1.CreateKeyRequest{
		Key: &key.Key{
			Name: "local-root-key", KeyStorageConfigId: keystore.GetId(),
			KeyType: key.KeyType_KEY_TYPE_ECDSA_P256, KeyDriverType: "softdbkms",
		},
	})
	if err != nil {
		return fmt.Errorf("create root key: %w", err)
	}
	fmt.Fprintln(os.Stderr, "Created local-root-key:", rootKey.GetId())
	rootConfig, err := anypb.New(&providerx509.CertificateProfileConfig{
		SignatureAlgorithm:          x509.SignatureAlgorithm_SIGNATURE_ALGORITHM_ECDSA_WITH_SHA256,
		AvailableKeyTypes:           []key.KeyType{key.KeyType_KEY_TYPE_ECDSA_P256},
		BasicConstraintsValid:       true,
		IncludeSubjectKeyIdentifier: true,
		UseKeyUsage:                 true,
		KeyUsageCritical:            true,
		KeyUsages:                   []x509.KeyUsage{x509.KeyUsage_KEY_USAGE_CERT_SIGN, x509.KeyUsage_KEY_USAGE_CRL_SIGN},
	})
	if err != nil {
		return err
	}
	rootProfile, err := c.CreateCertificateProfile(ctx, &cpv1.CreateCertificateProfileRequest{
		Profile: &cp.CertificateProfile{
			Name: "local-root", Purpose: cp.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_ROOT_CA,
			ValidityEndDate: timestamppb.New(time.Date(9999, time.December, 31, 23, 59, 59, 0, time.UTC)),
			ProviderId:      "x509", ProviderConfig: rootConfig,
		},
	})
	if err != nil {
		return fmt.Errorf("create root profile: %w", err)
	}
	fmt.Fprintln(os.Stderr, "Created local-root:", rootProfile.GetId())
	authorityConfig, err := anypb.New(&providerx509.AuthorityConfig{
		SignatureAlgorithm: x509.SignatureAlgorithm_SIGNATURE_ALGORITHM_ECDSA_WITH_SHA256,
		SubjectDnAttributes: []*x509.SubjectDNAttribute{{
			AttributeType:  x509.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_COMMON_NAME,
			AttributeValue: "Local Root CA",
		}},
	})
	if err != nil {
		return err
	}
	rootCA, err := c.CreateCertificateAuthority(ctx, &cav1.CreateCertificateAuthorityRequest{
		CertificateAuthority: &ca.CertificateAuthority{
			Name: "local-root-ca", KeyId: new(rootKey.GetId()), CertificateProfileId: rootProfile.GetId(),
			Issuer:     ca.CertificateAuthorityIssuer_CERTIFICATE_AUTHORITY_ISSUER_SELF_SIGNED,
			ProviderId: "x509", ProviderConfig: authorityConfig,
		},
	})
	if err != nil {
		return fmt.Errorf("create root CA: %w", err)
	}
	authority := rootCA.GetCertificateAuthority()
	if authority.GetStatus() != ca.CertificateAuthorityStatus_CERTIFICATE_AUTHORITY_STATUS_ACTIVE {
		return fmt.Errorf("CA %s is not active: %s", authority.GetId(), authority.GetStatus())
	}
	fmt.Fprintln(os.Stderr, "Created local-root-ca:", authority.GetId())
	issuanceConfig, err := anypb.New(&providerx509.CertificateProfileConfig{
		AllowCsrSubjectDnOverride: true,
		AllowCsrKeyUsageOverride:  true,
		AllowCsrExtensionOverride: true,
		UseSubjectAlternativeName: true,
		UseKeyUsage:               true,
		UseExtendedKeyUsage:       true,
	})
	if err != nil {
		return err
	}
	certificateProfile, err := c.CreateCertificateProfile(ctx, &cpv1.CreateCertificateProfileRequest{
		Profile: &cp.CertificateProfile{
			Name: "local-issuance", Purpose: cp.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_END_ENTITY,
			ValidityDuration: durationpb.New(42 * 24 * time.Hour), AllowValidityOverride: true,
			ProviderId: "x509", ProviderConfig: issuanceConfig,
		},
	})
	if err != nil {
		return fmt.Errorf("create issuance profile: %w", err)
	}
	fmt.Fprintln(os.Stderr, "Created local-issuance certificate profile:", certificateProfile.GetId())
	entityConfig, err := anypb.New(&providerx509.EndEntityProfileConfig{})
	if err != nil {
		return err
	}
	endEntityProfile, err := c.CreateEndEntityProfile(ctx, &eepv1.CreateEndEntityProfileRequest{
		Profile: &eep.EndEntityProfile{
			Name: "local-issuance", ProviderId: "x509", ProviderConfig: entityConfig,
			AvailableCertificateProfileIds:   []string{certificateProfile.GetId()},
			DefaultCertificateProfileId:      new(certificateProfile.GetId()),
			AvailableCertificateAuthorityIds: []string{authority.GetId()},
			DefaultCertificateAuthorityId:    new(authority.GetId()),
			UseValidityEndTime:               true,
			ValidityEndTimeModifiable:        true,
			AllowedRequests:                  1,
		},
	})
	if err != nil {
		return fmt.Errorf("create end entity profile: %w", err)
	}
	fmt.Fprintln(os.Stderr, "Created local-issuance end entity profile:", endEntityProfile.GetId())
	output, err := json.MarshalIndent(map[string]string{
		"key_storage_config_id":       keystore.GetId(),
		"key_id":                      rootKey.GetId(),
		"root_certificate_profile_id": rootProfile.GetId(),
		"certificate_authority_id":    authority.GetId(),
		"certificate_profile_id":      certificateProfile.GetId(),
		"end_entity_profile_id":       endEntityProfile.GetId(),
	}, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile("scripts/bootstrap.json", append(output, '\n'), 0o600); err != nil {
		return err
	}
	fmt.Println("Saved resource IDs to scripts/bootstrap.json")
	return nil
}
