package api

import "net/url"

func parseURL(p string) (*url.URL, error) { return url.ParseRequestURI(p) }
