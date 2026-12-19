package server_test

import "net/url"

func parseForm(s string) (url.Values, error) { return url.ParseQuery(s) }
