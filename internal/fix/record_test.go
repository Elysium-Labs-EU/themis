package fix

// noRecord is the Recorder of a test that does not look at what Apply records.
// It has no build tag, so the integration tests can use it too.
func noRecord([]byte) error { return nil }
