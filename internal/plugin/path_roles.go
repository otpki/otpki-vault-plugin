package plugin

import (
	"context"

	"github.com/otpki/otpki-vault/internal/plugin/fields"
	"github.com/otpki/otpki-vault/internal/plugin/store"

	"github.com/google/uuid"
	"github.com/hashicorp/vault/sdk/framework"
	"github.com/hashicorp/vault/sdk/logical"
	"github.com/otpki/otpki-vault/internal/plugin/otpki"
)

func (b *backend) pathRoleList() *framework.Path {
	return &framework.Path{
		Pattern:      "roles/?$",
		HelpSynopsis: "List configured issuance and signing roles.",
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.ListOperation: &framework.PathOperation{Callback: b.listRoles},
		},
	}
}

func (b *backend) listRoles(ctx context.Context, req *logical.Request, _ *framework.FieldData) (*logical.Response, error) {
	names, err := req.Storage.List(ctx, "roles/")
	if err != nil {
		return nil, err
	}
	return logical.ListResponse(names), nil
}

func (b *backend) pathRole() *framework.Path {
	return &framework.Path{
		Pattern:      "roles/" + framework.GenericNameRegex("name"),
		HelpSynopsis: "Configure OTPKI profiles and key settings for issuance and signing.",
		Fields: map[string]*framework.FieldSchema{
			"name":                   {Type: framework.TypeString, Description: "Role name."},
			"end_entity_profile_id":  {Type: framework.TypeString, Required: true, Description: "OTPKI end entity profile UUID."},
			"certificate_profile_id": {Type: framework.TypeString, Required: true, Description: "OTPKI certificate profile UUID."},
			"key_type":               {Type: framework.TypeString, Default: "rsa", Description: "Generated or CSR key type: rsa, ec, ed25519, ml-dsa, or any (signing only)."},
			"key_bits":               {Type: framework.TypeInt, Description: "Generated key size or minimum CSR key size: RSA bits (default 2048) or EC curve size (default 256); ignored for ed25519, ml-dsa, and any."},
			"parameter_set":          {Type: framework.TypeString, Description: "ML-DSA parameter set: ml-dsa-44 (default), ml-dsa-65, or ml-dsa-87; ignored for other key types."},
		},
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.UpdateOperation: &framework.PathOperation{Callback: b.writeRole},
			logical.ReadOperation:   &framework.PathOperation{Callback: b.readRole},
			logical.DeleteOperation: &framework.PathOperation{Callback: b.deleteRole},
		},
	}
}

func (b *backend) writeRole(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	eeProfile, err := fields.Get[string](data, "end_entity_profile_id")
	if err != nil {
		return logical.ErrorResponse("%s", err), nil
	}
	certProfile, err := fields.Get[string](data, "certificate_profile_id")
	if err != nil {
		return logical.ErrorResponse("%s", err), nil
	}
	for name, value := range map[string]string{"end_entity_profile_id": eeProfile, "certificate_profile_id": certProfile} {
		if _, err := uuid.Parse(value); err != nil {
			return logical.ErrorResponse("%s must be a UUID: %s", name, err), nil
		}
	}
	keyType, _ := data.Get("key_type").(string)
	keyBits, _ := data.Get("key_bits").(int)
	parameterSet, _ := data.Get("parameter_set").(string)
	keys := (otpki.KeyConfig{KeyType: keyType, KeyBits: keyBits, ParameterSet: parameterSet}).Normalize()
	if err := keys.Validate(); err != nil {
		return logical.ErrorResponse("%s", err), nil
	}
	role := store.Role{EndEntityProfileID: eeProfile, CertificateProfileID: certProfile, KeyConfig: keys}
	name, _ := data.Get("name").(string)
	entry, err := logical.StorageEntryJSON("roles/"+name, role)
	if err != nil {
		return nil, err
	}
	return nil, req.Storage.Put(ctx, entry)
}

func (b *backend) readRole(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	name, _ := data.Get("name").(string)
	role, err := store.LoadRole(ctx, req.Storage, name)
	if err != nil || role == nil {
		return nil, err
	}
	return &logical.Response{Data: map[string]any{
		"end_entity_profile_id": role.EndEntityProfileID, "certificate_profile_id": role.CertificateProfileID,
		"key_type": role.KeyType, "key_bits": role.KeyBits,
		"parameter_set": role.ParameterSet,
	}}, nil
}

func (b *backend) deleteRole(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	name, _ := data.Get("name").(string)
	return nil, req.Storage.Delete(ctx, "roles/"+name)
}
