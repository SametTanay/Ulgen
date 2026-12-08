package common

// ActiveOptions controls the safe-active test profile. With Enabled false a
// module sends only passive requests and benign reflection markers.
type ActiveOptions struct {
	// Enabled turns on non-destructive active payloads (-profile safe-active).
	Enabled bool
	// OASTDomain is a callback domain the tester controls (for example an
	// interactsh host). Out-of-band probes are sent only when it is set.
	OASTDomain string
	// MaxPoints caps the injection points a module tests. Default 40.
	MaxPoints int
}

// Points returns MaxPoints or the default.
func (o ActiveOptions) Points() int {
	if o.MaxPoints <= 0 {
		return 40
	}
	return o.MaxPoints
}
