package issuance

import (
	"encoding/asn1"
	"fmt"
	"net"
	"net/mail"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/hashicorp/vault/sdk/framework"
	"github.com/hashicorp/vault/sdk/helper/certutil"
	"github.com/otpki/otpki-vault/internal/plugin/fields"
	"github.com/otpki/otpki-vault/internal/plugin/otpki"
)

func ParseFields(data *framework.FieldData) (otpki.IssueRequest, ResponseOptions, error) {
	enrollment, options, err := ParseCommonFields(data)
	req := otpki.IssueRequest{EnrollmentOptions: enrollment}
	if err != nil {
		return req, options, err
	}
	stringsByName := make(map[string]string)
	for _, name := range []string{"common_name", "serial_number", "private_key_format"} {
		value, err := fields.Get[string](data, name)
		if err != nil {
			return req, options, err
		}
		stringsByName[name] = value
	}
	for name, dest := range map[string]*[]string{
		"organization": &req.Subject.Organization, "ou": &req.Subject.OrganizationalUnit,
		"country": &req.Subject.Country, "locality": &req.Subject.Locality, "province": &req.Subject.Province,
		"street_address": &req.Subject.StreetAddress, "postal_code": &req.Subject.PostalCode,
	} {
		value, err := fields.Get[[]string](data, name)
		if err != nil {
			return req, options, err
		}
		*dest = value
	}
	options.PrivateKeyFormat = stringsByName["private_key_format"]
	if options.PrivateKeyFormat != "pkcs8" && options.PrivateKeyFormat != "der" {
		return req, options, fmt.Errorf("private_key_format must be pkcs8 or der")
	}
	req.CommonName = strings.TrimSpace(stringsByName["common_name"])
	req.Subject.SerialNumber = stringsByName["serial_number"]
	altNames, err := fields.Get[[]string](data, "alt_names")
	if err != nil {
		return req, options, err
	}
	excludeCN, err := fields.Get[bool](data, "exclude_cn_from_sans")
	if err != nil {
		return req, options, err
	}
	if req.CommonName != "" && !excludeCN {
		altNames = append(slices.Clone(altNames), req.CommonName)
	}
	for _, name := range altNames {
		if strings.Contains(name, "@") {
			address, err := mail.ParseAddress(name)
			if err != nil || address.Address != name {
				return req, options, fmt.Errorf("invalid alt_names email %q", name)
			}
			if !slices.Contains(req.EmailAddresses, name) {
				req.EmailAddresses = append(req.EmailAddresses, name)
			}
		} else if !slices.Contains(req.DNSNames, name) {
			req.DNSNames = append(req.DNSNames, name)
		}
	}
	ips, err := fields.Get[[]string](data, "ip_sans")
	if err != nil {
		return req, options, err
	}
	for _, value := range ips {
		ip := net.ParseIP(value)
		if ip == nil {
			return req, options, fmt.Errorf("invalid ip_sans value %q", value)
		}
		req.IPAddresses = append(req.IPAddresses, ip)
	}
	uris, err := fields.Get[[]string](data, "uri_sans")
	if err != nil {
		return req, options, err
	}
	for _, value := range uris {
		uri, err := url.Parse(value)
		if err != nil || !uri.IsAbs() || strings.ContainsAny(value, " \t\r\n") {
			return req, options, fmt.Errorf("invalid uri_sans absolute URI %q", value)
		}
		req.URIs = append(req.URIs, uri)
	}
	others, err := fields.Get[[]string](data, "other_sans")
	if err != nil {
		return req, options, err
	}
	req.OtherSANs, err = parseOtherSANs(others)
	if err != nil {
		return req, options, err
	}
	return req, options, nil
}

func ParseCommonFields(data *framework.FieldData) (otpki.EnrollmentOptions, ResponseOptions, error) {
	var req otpki.EnrollmentOptions
	var options ResponseOptions
	stringsByName := make(map[string]string)
	for _, name := range []string{"ttl", "not_after", "format"} {
		value, err := fields.Get[string](data, name)
		if err != nil {
			return req, options, err
		}
		stringsByName[name] = value
	}
	options.Format = stringsByName["format"]
	if options.Format != "pem" && options.Format != "der" && options.Format != "pem_bundle" {
		return req, options, fmt.Errorf("format must be pem, der, or pem_bundle")
	}
	var err error
	options.RemoveRoots, err = fields.Get[bool](data, "remove_roots_from_chain")
	if err != nil {
		return req, options, err
	}
	if stringsByName["ttl"] != "" && stringsByName["not_after"] != "" {
		return req, options, fmt.Errorf("ttl and not_after are mutually exclusive")
	}
	if value := stringsByName["ttl"]; value != "" {
		req.TTL, err = time.ParseDuration(value)
		if err != nil || req.TTL <= 0 {
			return req, options, fmt.Errorf("ttl must be a positive duration, for example 24h")
		}
	}
	if value := stringsByName["not_after"]; value != "" {
		req.NotAfter, err = time.Parse(time.RFC3339, value)
		if err != nil || !req.NotAfter.After(time.Now()) {
			return req, options, fmt.Errorf("not_after must be a future RFC3339 timestamp")
		}
	}
	return req, options, nil
}

func parseOtherSANs(values []string) (map[string][]string, error) {
	result := make(map[string][]string)
	for _, value := range values {
		oid, rest, ok := strings.Cut(value, ";")
		encoding, text, hasValue := strings.Cut(rest, ":")
		if !ok || !hasValue || (!strings.EqualFold(encoding, "UTF8") && !strings.EqualFold(encoding, "UTF-8")) || !utf8.ValidString(text) {
			return nil, fmt.Errorf("other_sans must use <oid>;UTF8:<value>: %q", value)
		}
		parsed, err := certutil.StringToOid(oid)
		if err != nil {
			return nil, fmt.Errorf("invalid other_sans OID %q: %w", oid, err)
		}
		if _, err := asn1.Marshal(parsed); err != nil {
			return nil, fmt.Errorf("invalid other_sans OID %q: %w", oid, err)
		}
		result[oid] = append(result[oid], text)
	}
	return result, nil
}
