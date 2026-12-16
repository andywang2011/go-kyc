package kyc_test

import (
	"context"
	"fmt"
	"net/http"

	"github.com/andywang2011/go-kyc"
)

func ExampleNewFake() {
	ctx := context.Background()
	fake := kyc.NewFake(kyc.FakeConfig{})

	start, err := fake.Start(ctx, kyc.StartRequest{
		SubjectID: "user-42",
		ReturnURL: "https://app.example/kyc/callback",
		Locale:    "en",
	})
	if err != nil {
		panic(err)
	}

	st, err := fake.Status(ctx, start.ExternalID)
	if err != nil {
		panic(err)
	}
	fmt.Println(st.Status)
	// Output: pending
}

// A KYC decision arrives asynchronously, so the interesting part of an
// integration is what happens between starting a session and hearing back.
// SetFakeStatus drives the Fake provider through those transitions, which is
// how a business flow is tested without touching a real vendor.
func ExampleSetFakeStatus() {
	ctx := context.Background()
	provider := kyc.NewFake(kyc.FakeConfig{
		BaseRedirectURL: "https://verify.example",
	})

	start, err := provider.Start(ctx, kyc.StartRequest{
		SubjectID: "user-42",
		ReturnURL: "https://app.example/kyc/callback",
		Locale:    "en",
	})
	if err != nil {
		panic(err)
	}

	// A new session is pending: the user has not finished the flow.
	st, err := provider.Status(ctx, start.ExternalID)
	if err != nil {
		panic(err)
	}
	fmt.Println("after Start:", st.Status)
	fmt.Println("pending is not a decision:", st.Status == kyc.StatusPending)

	// The vendor approves.
	if err := kyc.SetFakeStatus(provider, start.ExternalID, kyc.StatusApproved); err != nil {
		panic(err)
	}
	st, err = provider.Status(ctx, start.ExternalID)
	if err != nil {
		panic(err)
	}
	fmt.Println("after approval:", st.Status)

	// Output:
	// after Start: pending
	// pending is not a decision: true
	// after approval: approved
}

// The Fake provider trusts a webhook body without verifying any signature, so
// it must never reach production: anyone who can reach the endpoint could
// approve themselves. It exists to drive business tests; the real providers
// verify a signature and refuse an unsigned request.
func ExampleNewFake_webhook() {
	ctx := context.Background()
	provider := kyc.NewFake(kyc.FakeConfig{})

	start, err := provider.Start(ctx, kyc.StartRequest{
		SubjectID: "user-42",
		ReturnURL: "https://app.example/kyc/callback",
	})
	if err != nil {
		panic(err)
	}

	body := fmt.Sprintf(`{"external_id":%q,"status":"approved","event_type":"review.completed"}`,
		start.ExternalID)

	// No signature header, and it is accepted. That is the point being made.
	event, err := provider.VerifyWebhook(ctx, http.Header{}, []byte(body))
	if err != nil {
		panic(err)
	}
	fmt.Println("status:", event.Status)
	fmt.Println("event type:", event.EventType)
	fmt.Println("accepted with no signature at all:", true)

	// Output:
	// status: approved
	// event type: review.completed
	// accepted with no signature at all: true
}
