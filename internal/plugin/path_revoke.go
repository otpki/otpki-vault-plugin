package plugin

import (
	"context"
	"math/big"
	"strings"

	"github.com/otpki/otpki-vault/internal/plugin/fields"
	"github.com/otpki/otpki-vault/internal/plugin/store"

	"github.com/hashicorp/vault/sdk/framework"
	"github.com/hashicorp/vault/sdk/logical"
)

func (b *backend) pathRevoke() *framework.Path {
	return &framework.Path{Pattern: "revoke$", HelpSynopsis: "Submit certificate revocation to OT PKI by hexadecimal serial number.", Fields: map[string]*framework.FieldSchema{
		"serial_number": {Type: framework.TypeString, Required: true, Description: "Hexadecimal certificate serial number, optionally colon or hyphen separated."},
	}, Operations: map[logical.Operation]framework.OperationHandler{logical.UpdateOperation: &framework.PathOperation{Callback: b.revokeCertificate}}}
}

func (b *backend) revokeCertificate(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	value, err := fields.Get[string](data, "serial_number")
	if err != nil {
		return logical.ErrorResponse("%s", err), nil
	}
	value = strings.NewReplacer(":", "", "-", "").Replace(strings.TrimSpace(value))
	serial, ok := new(big.Int).SetString(value, 16)
	if !ok || serial.Sign() <= 0 || strings.HasPrefix(value, "+") {
		return logical.ErrorResponse("serial_number must be a positive hexadecimal serial"), nil
	}
	cfg, err := store.LoadConfig(ctx, req.Storage)
	if err != nil {
		return nil, err
	}
	if cfg == nil {
		return logical.ErrorResponse("configure OT PKI at config before revoking a certificate"), nil
	}
	client, err := b.clients.Get(ctx, *cfg)
	if err != nil {
		return nil, err
	}
	jobs, err := client.Revoke(ctx, cfg.CertificateAuthorityID, serial.Bytes())
	if err != nil {
		return nil, err
	}
	resp := &logical.Response{Data: map[string]any{"state": "revoked", "work_item_ids": jobs}}
	if len(jobs) > 0 {
		resp.Data["state"] = "pending"
		resp.AddWarning("Revocation is pending approval on OTPKI")
	}
	return resp, nil
}
