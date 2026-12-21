package fields

import (
	"fmt"

	"github.com/hashicorp/vault/sdk/framework"
)

// Get reads a typed field and applies its schema default.
func Get[T any](data *framework.FieldData, fieldName string) (T, error) {
	var zero T
	value, ok, err := data.GetOkErr(fieldName)
	if err != nil {
		return zero, fmt.Errorf("invalid %s: %w", fieldName, err)
	}
	if !ok {
		if data.Schema[fieldName].Required {
			return zero, fmt.Errorf("%s is required", fieldName)
		}
		value = data.GetDefaultOrZero(fieldName)
	}
	typed, ok := value.(T)
	if !ok {
		return zero, fmt.Errorf("%s must be of type %T", fieldName, zero)
	}
	return typed, nil
}
