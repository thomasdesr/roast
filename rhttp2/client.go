package rhttp2

import (
	"net/http"

	"github.com/aws/aws-sdk-go-v2/aws/arn"

	"github.com/thomasdesr/roast"
)

// Client returns an http.Client whose Transport is Transport(allowedRoles,
// opts...).
func Client(allowedRoles []arn.ARN, opts ...roast.Option[roast.Dialer]) (*http.Client, error) {
	tr, err := Transport(allowedRoles, opts...)
	if err != nil {
		return nil, err
	}

	return &http.Client{
		Transport: tr,
	}, nil
}
