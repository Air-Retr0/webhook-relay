package delivery

import (
	"errors"
	"net/http"
	"testing"
	"time"
)

func TestParseRetryAfter(t *testing.T) {
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	if d := parseRetryAfter("120", now); d != 2*time.Minute {
		t.Fatalf("seconds: %s", d)
	}
	if d := parseRetryAfter(now.Add(30*time.Second).Format(http.TimeFormat), now); d != 30*time.Second {
		t.Fatalf("http date: %s", d)
	}
	for _, v := range []string{"", "-5", "soon", now.Add(-time.Minute).Format(http.TimeFormat)} {
		if d := parseRetryAfter(v, now); d != 0 {
			t.Fatalf("%q should be ignored, got %s", v, d)
		}
	}
}

func TestOverloadedClassification(t *testing.T) {
	for _, c := range []struct {
		status int
		err    error
		want   bool
	}{
		{0, errors.New("dial"), true}, {500, nil, true}, {503, nil, true}, {429, nil, true}, {408, nil, true},
		{400, nil, false}, {401, nil, false}, {404, nil, false},
	} {
		if got := overloaded(c.status, c.err); got != c.want {
			t.Errorf("status %d err %v: got %v", c.status, c.err, got)
		}
	}
}
