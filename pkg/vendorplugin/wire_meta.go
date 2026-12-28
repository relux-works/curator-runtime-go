package vendorplugin

// WireMetadataProvider is an optional interface implemented by built-in vendors
// so external harness composition (SPEC-005 Quadrant 3) can query the vendor's
// wire protocol family and default credential environment variable name from
// the authoritative vendor plugin itself without duplicating vendor ID tables.
type WireMetadataProvider interface {
	WireProtocol() string
	DefaultAuthEnv() string
}

// WireMetadata returns the vendor's declared wire protocol family and default
// credential environment variable name when the vendor implements
// WireMetadataProvider.
func WireMetadata(v Vendor) (wireProtocol string, defaultAuthEnv string, ok bool) {
	if p, implemented := v.(WireMetadataProvider); implemented {
		return p.WireProtocol(), p.DefaultAuthEnv(), true
	}
	return "", "", false
}
