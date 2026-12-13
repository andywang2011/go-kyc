package kyc

// FakeConfig configures the in-memory Fake provider.
type FakeConfig struct {
	// BaseRedirectURL is prepended to session paths in StartResult.RedirectURL.
	BaseRedirectURL string
}
