package helpers

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"

	cav1 "github.com/otpki/otpki-vault/gen/otpki/public/issuance/certificate_authority/v1"
	cpv1 "github.com/otpki/otpki-vault/gen/otpki/public/issuance/certificate_profile/v1"
	eepv1 "github.com/otpki/otpki-vault/gen/otpki/public/issuance/end_entity_profile/v1"
	keyv1 "github.com/otpki/otpki-vault/gen/otpki/public/issuance/key/v1"
	kscv1 "github.com/otpki/otpki-vault/gen/otpki/public/issuance/key_storage_config/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

func request[T proto.Message](ctx context.Context, c *Client, method, path string, body proto.Message) (T, error) {
	var zero T
	var reader io.Reader
	if body != nil {
		data, err := protojson.Marshal(body)
		if err != nil {
			return zero, fmt.Errorf("encode %s %s: %w", method, path, err)
		}
		reader = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.endpoint+path, reader)
	if err != nil {
		return zero, err
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return zero, fmt.Errorf("%s %s: %w", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return zero, fmt.Errorf("read %s %s: %w", method, path, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return zero, fmt.Errorf("%s %s: %s: %s", method, path, resp.Status, data)
	}
	return UnmarshalAnyProto[T](data)
}

func UnmarshalAnyProto[T proto.Message](data []byte) (T, error) {
	var zero T
	message, ok := zero.ProtoReflect().New().Interface().(T)
	if !ok {
		return zero, fmt.Errorf("cannot initialize protobuf message %T", zero)
	}
	if err := protojson.Unmarshal(data, message); err != nil {
		return zero, err
	}
	return message, nil
}

func (c *Client) CreateKeyStorageConfig(ctx context.Context, req *kscv1.CreateKeyStorageConfigRequest) (*kscv1.CreateKeyStorageConfigResponse, error) {
	return request[*kscv1.CreateKeyStorageConfigResponse](ctx, c, http.MethodPost, "/v1/issuance/key-storage-configs", req.GetConfig())
}

func (c *Client) CreateKey(ctx context.Context, req *keyv1.CreateKeyRequest) (*keyv1.CreateKeyResponse, error) {
	return request[*keyv1.CreateKeyResponse](ctx, c, http.MethodPost, "/v1/issuance/keys", req.GetKey())
}

func (c *Client) CreateCertificateProfile(ctx context.Context, req *cpv1.CreateCertificateProfileRequest) (*cpv1.CreateCertificateProfileResponse, error) {
	return request[*cpv1.CreateCertificateProfileResponse](ctx, c, http.MethodPost, "/v1/issuance/profiles/certificate", req.GetProfile())
}

func (c *Client) CreateCertificateAuthority(ctx context.Context, req *cav1.CreateCertificateAuthorityRequest) (*cav1.CreateCertificateAuthorityResponse, error) {
	return request[*cav1.CreateCertificateAuthorityResponse](ctx, c, http.MethodPost, "/v1/issuance/certificate-authorities", req.GetCertificateAuthority())
}

func (c *Client) CreateEndEntityProfile(ctx context.Context, req *eepv1.CreateEndEntityProfileRequest) (*eepv1.CreateEndEntityProfileResponse, error) {
	return request[*eepv1.CreateEndEntityProfileResponse](ctx, c, http.MethodPost, "/v1/issuance/profiles/end-entity", req.GetProfile())
}
