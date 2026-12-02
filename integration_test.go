package main

import (
    "context"
    "encoding/json"
    "net/http"
    "net/http/httptest"
    "os"
    "strings"
    "testing"
    "time"

    "github.com/google/uuid"
    "github.com/jackc/pgx/v5/pgxpool"
    "golang.org/x/crypto/bcrypt"
)

func integrationApp(t *testing.T) (*App, func()) {
    t.Helper()

    if os.Getenv("RUN_INTEGRATION") != "1" {
        t.Skip("set RUN_INTEGRATION=1 to run PostgreSQL integration tests")
    }

    dsn := os.Getenv("TEST_DATABASE_URL")
    if dsn == "" {
        dsn = "postgres://app_test:Test12345@127.0.0.1:5432/appdb_test?sslmode=disable"
    }

    ctx := context.Background()
    cfg, err := pgxpool.ParseConfig(dsn)
    if err != nil {
        t.Fatalf("parse test database URL: %v", err)
    }

    db, err := pgxpool.NewWithConfig(ctx, cfg)
    if err != nil {
        t.Fatalf("create test database pool: %v", err)
    }

    if err := db.Ping(ctx); err != nil {
        db.Close()
        t.Fatalf("ping test database: %v", err)
    }

    app := &App{db: db, jwtSecret: []byte("integration-test-secret")}
    cleanup := func() { db.Close() }
    return app, cleanup
}

func testMux(app *App) http.Handler {
    mux := http.NewServeMux()
    mux.HandleFunc("GET /health", app.health)
    mux.HandleFunc("POST /api/v1/auth/login", app.login)

    protected := func(method, path, permission string, handler http.HandlerFunc) {
        wrapped := chain(
            handler,
            func(next http.Handler) http.Handler {
                return app.require(permission, next)
            },
            func(next http.Handler) http.Handler {
                return auth(app, next)
            },
        )
        mux.Handle(method+" "+path, wrapped)
    }

    protected("POST", "/api/v1/users", "user:create", app.createUser)
    protected("GET", "/api/v1/users", "user:read", app.listUsers)
    protected("DELETE", "/api/v1/users/{id}", "user:delete", app.deleteUser)
    protected("POST", "/api/v1/roles", "role:create", app.createRole)
    protected("POST", "/api/v1/users/{id}/roles", "role:assign", app.assignRole)
    protected("GET", "/api/v1/audit-logs", "audit:read", app.auditList)

    return mux
}

type integrationFixture struct {
    tenantA uuid.UUID
    tenantB uuid.UUID
    admin   uuid.UUID
    userA   uuid.UUID
    userB   uuid.UUID
}

func seedIntegrationData(t *testing.T, app *App) integrationFixture {
    t.Helper()
    ctx := context.Background()
    suffix := strings.ToUpper(strings.ReplaceAll(uuid.NewString()[:8], "-", ""))

    var f integrationFixture
    passwordHash, err := bcrypt.GenerateFromPassword([]byte("Admin@12345"), bcrypt.MinCost)
    if err != nil {
        t.Fatalf("hash password: %v", err)
    }

    err = app.db.QueryRow(ctx,
        `INSERT INTO tenants(name, code) VALUES($1, $2) RETURNING id`,
        "Integration Tenant A "+suffix, "TESTA_"+suffix,
    ).Scan(&f.tenantA)
    if err != nil {
        t.Fatalf("insert tenant A: %v", err)
    }

    err = app.db.QueryRow(ctx,
        `INSERT INTO tenants(name, code) VALUES($1, $2) RETURNING id`,
        "Integration Tenant B "+suffix, "TESTB_"+suffix,
    ).Scan(&f.tenantB)
    if err != nil {
        t.Fatalf("insert tenant B: %v", err)
    }

    err = app.db.QueryRow(ctx,
        `INSERT INTO users(email, password_hash, first_name, last_name)
         VALUES($1, $2, $3, $4) RETURNING id`,
        "admin_"+strings.ToLower(suffix)+"@example.com",
        string(passwordHash), "Test", "Admin",
    ).Scan(&f.admin)
    if err != nil {
        t.Fatalf("insert admin: %v", err)
    }

    err = app.db.QueryRow(ctx,
        `INSERT INTO users(email, password_hash, first_name, last_name)
         VALUES($1, $2, $3, $4) RETURNING id`,
        "usera_"+strings.ToLower(suffix)+"@example.com",
        string(passwordHash), "Tenant", "A User",
    ).Scan(&f.userA)
    if err != nil {
        t.Fatalf("insert user A: %v", err)
    }

    err = app.db.QueryRow(ctx,
        `INSERT INTO users(email, password_hash, first_name, last_name)
         VALUES($1, $2, $3, $4) RETURNING id`,
        "userb_"+strings.ToLower(suffix)+"@example.com",
        string(passwordHash), "Tenant", "B User",
    ).Scan(&f.userB)
    if err != nil {
        t.Fatalf("insert user B: %v", err)
    }

    _, err = app.db.Exec(ctx,
        `INSERT INTO tenant_memberships(tenant_id, user_id) VALUES
         ($1, $2), ($1, $3), ($4, $5)`,
        f.tenantA, f.admin, f.userA, f.tenantB, f.userB,
    )
    if err != nil {
        t.Fatalf("insert memberships: %v", err)
    }

    var roleID uuid.UUID
    err = app.db.QueryRow(ctx,
        `INSERT INTO roles(tenant_id, name, description)
         VALUES($1, $2, $3) RETURNING id`,
        f.tenantA, "Integration Admin", "Integration test role",
    ).Scan(&roleID)
    if err != nil {
        t.Fatalf("insert role: %v", err)
    }

    _, err = app.db.Exec(ctx,
        `INSERT INTO user_roles(tenant_id, user_id, role_id) VALUES($1, $2, $3)`,
        f.tenantA, f.admin, roleID,
    )
    if err != nil {
        t.Fatalf("assign role: %v", err)
    }

    _, err = app.db.Exec(ctx,
        `INSERT INTO role_permissions(role_id, permission_id)
         SELECT $1, id FROM permissions`, roleID,
    )
    if err != nil {
        t.Fatalf("assign permissions: %v", err)
    }

    return f
}

func loginForTest(t *testing.T, handler http.Handler, email string, tenantID uuid.UUID) string {
    t.Helper()
    body := `{"email":"` + email + `","password":"Admin@12345","tenant_id":"` + tenantID.String() + `"}`
    req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(body))
    req.Header.Set("Content-Type", "application/json")
    rec := httptest.NewRecorder()

    handler.ServeHTTP(rec, req)
    if rec.Code != http.StatusOK {
        t.Fatalf("login status: expected 200, got %d; body=%s", rec.Code, rec.Body.String())
    }

    var response struct { AccessToken string `json:"access_token"` }
    if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
        t.Fatalf("decode login response: %v", err)
    }
    if response.AccessToken == "" {
        t.Fatal("login response did not contain access_token")
    }
    return response.AccessToken
}

func TestIntegrationHealth(t *testing.T) {
    app, cleanup := integrationApp(t)
    defer cleanup()

    handler := testMux(app)
    req := httptest.NewRequest(http.MethodGet, "/health", nil)
    rec := httptest.NewRecorder()
    handler.ServeHTTP(rec, req)

    if rec.Code != http.StatusOK {
        t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
    }
}

func TestIntegrationLoginAndTenantScopedList(t *testing.T) {
    app, cleanup := integrationApp(t)
    defer cleanup()
    fixture := seedIntegrationData(t, app)
    handler := testMux(app)

    var email string
    err := app.db.QueryRow(context.Background(),
        `SELECT email FROM users WHERE id=$1`, fixture.admin,
    ).Scan(&email)
    if err != nil {
        t.Fatalf("read admin email: %v", err)
    }

    token := loginForTest(t, handler, email, fixture.tenantA)

    req := httptest.NewRequest(http.MethodGet, "/api/v1/users", nil)
    req.Header.Set("Authorization", "Bearer "+token)
    rec := httptest.NewRecorder()
    handler.ServeHTTP(rec, req)

    if rec.Code != http.StatusOK {
        t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
    }

    var response struct { Data []struct { ID string `json:"id"` } `json:"data"` }
    if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
        t.Fatalf("decode list response: %v", err)
    }

    for _, user := range response.Data {
        if user.ID == fixture.userB.String() {
            t.Fatal("tenant A response exposed a tenant B user")
        }
    }
}

func TestIntegrationCrossTenantDeleteReturns404(t *testing.T) {
    app, cleanup := integrationApp(t)
    defer cleanup()
    fixture := seedIntegrationData(t, app)
    handler := testMux(app)

    var email string
    err := app.db.QueryRow(context.Background(),
        `SELECT email FROM users WHERE id=$1`, fixture.admin,
    ).Scan(&email)
    if err != nil {
        t.Fatalf("read admin email: %v", err)
    }

    token := loginForTest(t, handler, email, fixture.tenantA)

    req := httptest.NewRequest(
        http.MethodDelete,
        "/api/v1/users/"+fixture.userB.String(),
        nil,
    )
    req.Header.Set("Authorization", "Bearer "+token)
    rec := httptest.NewRecorder()
    handler.ServeHTTP(rec, req)

    if rec.Code != http.StatusNotFound {
        t.Fatalf("expected cross-tenant delete to return 404, got %d: %s", rec.Code, rec.Body.String())
    }
}

func TestIntegrationMissingPermissionReturns403(t *testing.T) {
    app, cleanup := integrationApp(t)
    defer cleanup()
    fixture := seedIntegrationData(t, app)
    handler := testMux(app)

    // Remove all permissions from the integration admin role.
    _, err := app.db.Exec(context.Background(),
        `DELETE FROM role_permissions WHERE role_id IN (
            SELECT role_id FROM user_roles WHERE tenant_id=$1 AND user_id=$2
        )`, fixture.tenantA, fixture.admin,
    )
    if err != nil {
        t.Fatalf("remove permissions: %v", err)
    }

    var email string
    err = app.db.QueryRow(context.Background(),
        `SELECT email FROM users WHERE id=$1`, fixture.admin,
    ).Scan(&email)
    if err != nil {
        t.Fatalf("read admin email: %v", err)
    }

    token := loginForTest(t, handler, email, fixture.tenantA)
    req := httptest.NewRequest(http.MethodGet, "/api/v1/users", nil)
    req.Header.Set("Authorization", "Bearer "+token)
    rec := httptest.NewRecorder()
    handler.ServeHTTP(rec, req)

    if rec.Code != http.StatusForbidden {
        t.Fatalf("expected 403, got %d: %s", rec.Code, rec.Body.String())
    }
}

func TestIntegrationSoftDeleteRemovesUserFromList(t *testing.T) {
    app, cleanup := integrationApp(t)
    defer cleanup()
    fixture := seedIntegrationData(t, app)
    handler := testMux(app)

    var email string
    err := app.db.QueryRow(context.Background(),
        `SELECT email FROM users WHERE id=$1`, fixture.admin,
    ).Scan(&email)
    if err != nil {
        t.Fatalf("read admin email: %v", err)
    }

    token := loginForTest(t, handler, email, fixture.tenantA)

    deleteReq := httptest.NewRequest(
        http.MethodDelete,
        "/api/v1/users/"+fixture.userA.String(),
        nil,
    )
    deleteReq.Header.Set("Authorization", "Bearer "+token)
    deleteRec := httptest.NewRecorder()
    handler.ServeHTTP(deleteRec, deleteReq)

    if deleteRec.Code != http.StatusNoContent {
        t.Fatalf("expected 204, got %d: %s", deleteRec.Code, deleteRec.Body.String())
    }

    listReq := httptest.NewRequest(http.MethodGet, "/api/v1/users", nil)
    listReq.Header.Set("Authorization", "Bearer "+token)
    listRec := httptest.NewRecorder()
    handler.ServeHTTP(listRec, listReq)

    if listRec.Code != http.StatusOK {
        t.Fatalf("expected 200, got %d: %s", listRec.Code, listRec.Body.String())
    }

    if strings.Contains(listRec.Body.String(), fixture.userA.String()) {
        t.Fatal("soft-deleted user appeared in normal list")
    }
}

var _ = time.Second