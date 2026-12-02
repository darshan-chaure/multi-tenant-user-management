package main

import (
    "net/http"
    "net/http/httptest"
    "testing"
    "time"

    "github.com/google/uuid"
)

func TestHashTokenIsDeterministic(t *testing.T) {
    input := "refresh-token-value"

    first := hashToken(input)
    second := hashToken(input)

    if first == "" {
        t.Fatal("hashToken returned an empty hash")
    }
    if first != second {
        t.Fatalf("hashToken is not deterministic: %q != %q", first, second)
    }
    if len(first) != 64 {
        t.Fatalf("expected SHA-256 hex length 64, got %d", len(first))
    }
}

func TestEnvReturnsEnvironmentValue(t *testing.T) {
    t.Setenv("TEST_ENV_VALUE", "configured")

    got := env("TEST_ENV_VALUE", "fallback")
    if got != "configured" {
        t.Fatalf("expected configured, got %q", got)
    }
}

func TestEnvReturnsFallback(t *testing.T) {
    t.Setenv("TEST_ENV_MISSING", "")

    got := env("TEST_ENV_MISSING", "fallback")
    if got != "fallback" {
        t.Fatalf("expected fallback, got %q", got)
    }
}

func TestSignAndParseAccessToken(t *testing.T) {
    app := &App{jwtSecret: []byte("unit-test-secret")}
    userID := uuid.NewString()
    tenantID := uuid.NewString()

    token, err := app.signToken(userID, tenantID, "access", 5*time.Minute)
    if err != nil {
        t.Fatalf("signToken returned error: %v", err)
    }

    parsed, err := app.parseToken(token)
    if err != nil {
        t.Fatalf("parseToken returned error: %v", err)
    }

    if parsed.UserID != userID {
        t.Fatalf("expected user %s, got %s", userID, parsed.UserID)
    }
    if parsed.TenantID != tenantID {
        t.Fatalf("expected tenant %s, got %s", tenantID, parsed.TenantID)
    }
    if parsed.Kind != "access" {
        t.Fatalf("expected access token, got %s", parsed.Kind)
    }
}

func TestRefreshTokenIsRejectedAsAccessToken(t *testing.T) {
    app := &App{jwtSecret: []byte("unit-test-secret")}

    token, err := app.signToken(uuid.NewString(), uuid.NewString(), "refresh", 5*time.Minute)
    if err != nil {
        t.Fatalf("signToken returned error: %v", err)
    }

    if _, err := app.parseToken(token); err == nil {
        t.Fatal("expected refresh token to be rejected as access token")
    }
}

func TestExpiredTokenIsRejected(t *testing.T) {
    app := &App{jwtSecret: []byte("unit-test-secret")}

    token, err := app.signToken(uuid.NewString(), uuid.NewString(), "access", -time.Minute)
    if err != nil {
        t.Fatalf("signToken returned error: %v", err)
    }

    if _, err := app.parseToken(token); err == nil {
        t.Fatal("expected expired token to be rejected")
    }
}

func TestInvalidTokenIsRejected(t *testing.T) {
    app := &App{jwtSecret: []byte("unit-test-secret")}

    if _, err := app.parseToken("not-a-jwt"); err == nil {
        t.Fatal("expected invalid token to be rejected")
    }
}

func TestWriteJSON(t *testing.T) {
    recorder := httptest.NewRecorder()
    request := httptest.NewRequest(http.MethodGet, "/", nil)

    writeJSON(recorder, http.StatusCreated, map[string]string{"status": "ok"})

    if recorder.Code != http.StatusCreated {
        t.Fatalf("expected status 201, got %d", recorder.Code)
    }
    if got := recorder.Header().Get("Content-Type"); got != "application/json" {
        t.Fatalf("expected application/json, got %q", got)
    }
    _ = request
}

func TestHealthRequiresDatabase(t *testing.T) {
    // This test is intentionally not included because health requires a live DB.
    // The database-backed health check is covered by integration_test.go.
}