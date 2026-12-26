package api

import (
	"encoding/json/v2"
	"strings"
	"testing"
	"time"

	"github.com/moonrhythm/validator"
)

func TestLocationFeaturesJSON(t *testing.T) {
	enabled := &struct{}{}
	got, err := json.Marshal(LocationFeatures{
		Disk:      enabled,
		WAF:       enabled,
		Cache:     enabled,
		Transform: enabled,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Presence of {} is the feature flag. omitempty under v2 would drop these
	// because {} is an empty JSON value; omitzero keeps them.
	want := `{"disk":{},"waf":{},"cache":{},"transform":{}}`
	if string(got) != want {
		t.Fatalf("enabled features = %s, want %s", got, want)
	}

	got, err = json.Marshal(LocationFeatures{})
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "{}" {
		t.Fatalf("zero features = %s, want {}", got)
	}
}

func TestZeroTimeOmitted(t *testing.T) {
	got, err := json.Marshal(DomainVerificationDNS{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(got), "0001-01-01") {
		t.Fatalf("zero times should be omitted, got %s", got)
	}

	ts := time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC)
	got, err = json.Marshal(DomainVerificationDNS{VerifiedAt: ts})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(got), `"verifiedAt":"2026-08-01T00:00:00Z"`) {
		t.Fatalf("non-zero verifiedAt missing: %s", got)
	}
	if strings.Contains(string(got), "lastCheckedAt") {
		t.Fatalf("zero lastCheckedAt should be omitted, got %s", got)
	}
}

func TestStatusJSONRoundTrip(t *testing.T) {
	b, err := json.Marshal(Success)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != `"success"` {
		t.Fatalf("Marshal(Success) = %s", b)
	}
	var s Status
	if err := json.Unmarshal([]byte(`"pending"`), &s); err != nil {
		t.Fatal(err)
	}
	if s != Pending {
		t.Fatalf("Unmarshal pending = %v", s)
	}
}

func TestRoleListProjectCase(t *testing.T) {
	for _, in := range []string{`{"project":"p"}`, `{"Project":"p"}`} {
		var m RoleList
		if err := json.Unmarshal([]byte(in), &m); err != nil {
			t.Fatal(err)
		}
		if m.Project != "p" {
			t.Fatalf("%s decoded to %+v", in, m)
		}
	}
	b, err := json.Marshal(RoleList{Project: "p"})
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != `{"Project":"p"}` {
		t.Fatalf("got %s", b)
	}
}

// Error envelopes must always encode, even if the message has invalid UTF-8.
func TestErrorMarshalInvalidUTF8(t *testing.T) {
	v := validator.New()
	v.Must(false, "bad \xff value")
	for _, e := range []error{
		&DomainInUsedError{Routes: []string{"a\xff/"}},
		WrapValidate(v),
	} {
		b, err := json.Marshal(e)
		if err != nil {
			t.Fatalf("%T: %v", e, err)
		}
		if !strings.Contains(string(b), "\ufffd") {
			t.Fatalf("%T: invalid UTF-8 not replaced: %s", e, b)
		}
	}
}

func TestStrictDecode(t *testing.T) {
	for name, in := range map[string]string{
		"duplicate key": `{"project":"a","project":"b"}`,
		"invalid UTF-8": "{\"project\":\"\xff\"}",
	} {
		var m AlertGet
		if err := json.Unmarshal([]byte(in), &m); err == nil {
			t.Errorf("%s: want error, got %+v", name, m)
		}
	}
	var m AlertGet
	if err := json.Unmarshal([]byte(`{"PROJECT":"a"}`), &m); err != nil || m.Project != "" {
		t.Errorf("tagged names must match case-sensitively: %+v, %v", m, err)
	}
}

func TestEmailAddrUnmarshal(t *testing.T) {
	var a EmailAddr
	if err := json.Unmarshal([]byte(`"user@example.com"`), &a); err != nil {
		t.Fatal(err)
	}
	if a.Email != "user@example.com" || a.Name != "" {
		t.Fatalf("string form = %+v", a)
	}
	if err := json.Unmarshal([]byte(`{"email":"a@b.c","name":"Ada"}`), &a); err != nil {
		t.Fatal(err)
	}
	if a.Email != "a@b.c" || a.Name != "Ada" {
		t.Fatalf("object form = %+v", a)
	}
}
