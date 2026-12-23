package plugin

import (
	"errors"

	"github.com/hashicorp/vault/sdk/logical"
	"github.com/otpki/otpki-vault/internal/plugin/otpki"
)

func issuanceError(err error) (*logical.Response, error) {
	if requestError, ok := errors.AsType[*otpki.RequestError](err); ok {
		return logical.ErrorResponse("%s", requestError), nil
	}
	return nil, err
}
