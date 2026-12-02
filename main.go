package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	_ "fmt"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	_ "github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/bcrypt"
)

type ctxKey string

const claimsKey ctxKey = "claims"

type Claims struct {
	UserID   string `json:"sub"`
	TenantID string `json:"tenant_id"`
	Kind     string `json:"token_type"`
	jwt.RegisteredClaims
}

type App struct {
	db        *pgxpool.Pool
	jwtSecret []byte
}

type APIError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}
type ErrorResponse struct {
	Error APIError `json:"error"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
func fail(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, ErrorResponse{Error: APIError{code, message}})
}
func decode(w http.ResponseWriter, r *http.Request, dst any) bool {
	if err := json.NewDecoder(r.Body).Decode(dst); err != nil {
		fail(w, 400, "INVALID_JSON", "Invalid JSON body")
		return false
	}
	return true
}
func env(k, fallback string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return fallback
}

func (a *App) signToken(userID, tenantID, kind string, duration time.Duration) (string, error) {
	now := time.Now()
	c := Claims{UserID: userID, TenantID: tenantID, Kind: kind, RegisteredClaims: jwt.RegisteredClaims{
		Subject: userID, IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(duration)),
		ID: uuid.NewString(), Issuer: "multitenant-api",
	}}
	return jwt.NewWithClaims(jwt.SigningMethodHS256, c).SignedString(a.jwtSecret)
}
func (a *App) parseToken(raw string) (*Claims, error) {
	tok, err := jwt.ParseWithClaims(raw, &Claims{}, func(t *jwt.Token) (any, error) {
		if t.Method != jwt.SigningMethodHS256 {
			return nil, errors.New("unexpected signing method")
		}
		return a.jwtSecret, nil
	})
	if err != nil || !tok.Valid {
		return nil, errors.New("invalid token")
	}
	c, ok := tok.Claims.(*Claims)
	if !ok || c.Kind != "access" {
		return nil, errors.New("invalid access token")
	}
	return c, nil
}
func auth(a *App, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := r.Header.Get("Authorization")
		if !strings.HasPrefix(h, "Bearer ") {
			fail(w, 401, "UNAUTHORIZED", "Authentication is required")
			return
		}
		c, err := a.parseToken(strings.TrimPrefix(h, "Bearer "))
		if err != nil {
			fail(w, 401, "UNAUTHORIZED", "Invalid or expired access token")
			return
		}
		var status string
		err = a.db.QueryRow(r.Context(), `SELECT t.status FROM tenants t JOIN tenant_memberships m ON m.tenant_id=t.id JOIN users u ON u.id=m.user_id WHERE t.id=$1 AND u.id=$2 AND m.status='active' AND u.deleted_at IS NULL`, c.TenantID, c.UserID).Scan(&status)
		if err != nil || status != "active" {
			fail(w, 401, "UNAUTHORIZED", "User is not active in this tenant")
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), claimsKey, c)))
	})
}
func claims(r *http.Request) *Claims { return r.Context().Value(claimsKey).(*Claims) }

func (a *App) require(permission string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c := claims(r)
		var ok bool
		err := a.db.QueryRow(r.Context(), `SELECT EXISTS(SELECT 1 FROM user_roles ur JOIN role_permissions rp ON rp.role_id=ur.role_id JOIN permissions p ON p.id=rp.permission_id WHERE ur.tenant_id=$1 AND ur.user_id=$2 AND p.name=$3)`, c.TenantID, c.UserID, permission).Scan(&ok)
		if err != nil {
			fail(w, 500, "DATABASE_ERROR", "Database error")
			return
		}
		if !ok {
			fail(w, 403, "FORBIDDEN", "Required permission: "+permission)
			return
		}
		next.ServeHTTP(w, r)
	})
}
func chain(h http.Handler, ms ...func(http.Handler) http.Handler) http.Handler {
	for i := len(ms) - 1; i >= 0; i-- {
		h = ms[i](h)
	}
	return h
}

func hashToken(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }
func (a *App) audit(ctx context.Context, tenant, actor, action, target string, targetID *uuid.UUID, meta any) {
	b, _ := json.Marshal(meta)
	_, _ = a.db.Exec(ctx, `INSERT INTO audit_logs(tenant_id,actor_user_id,action,target_type,target_id,metadata) VALUES($1,$2,$3,$4,$5,$6)`, tenant, actor, action, target, targetID, b)
}

func (a *App) health(w http.ResponseWriter, r *http.Request) {
	if err := a.db.Ping(r.Context()); err != nil {
		fail(w, 503, "UNAVAILABLE", "Database unavailable")
		return
	}
	writeJSON(w, 200, map[string]string{"status": "ok"})
}

type loginRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
	TenantID string `json:"tenant_id"`
}

func (a *App) login(w http.ResponseWriter, r *http.Request) {
	var in loginRequest
	if !decode(w, r, &in) {
		return
	}
	var id, hash, tenantStatus string
	err := a.db.QueryRow(r.Context(), `SELECT u.id,u.password_hash,t.status FROM users u JOIN tenant_memberships m ON m.user_id=u.id JOIN tenants t ON t.id=m.tenant_id WHERE lower(u.email)=lower($1) AND m.tenant_id=$2 AND m.status='active' AND u.status='active' AND u.deleted_at IS NULL`, in.Email, in.TenantID).Scan(&id, &hash, &tenantStatus)
	if err != nil || bcrypt.CompareHashAndPassword([]byte(hash), []byte(in.Password)) != nil || tenantStatus != "active" {
		fail(w, 401, "INVALID_CREDENTIALS", "Invalid credentials")
		return
	}
	access, _ := a.signToken(id, in.TenantID, "access", 15*time.Minute)
	refresh, _ := a.signToken(id, in.TenantID, "refresh", 7*24*time.Hour)
	_, _ = a.db.Exec(r.Context(), `INSERT INTO refresh_tokens(user_id,tenant_id,token_hash,expires_at) VALUES($1,$2,$3,$4)`, id, in.TenantID, hashToken(refresh), time.Now().Add(7*24*time.Hour))
	uid := uuid.MustParse(id)
	tid := uuid.MustParse(in.TenantID)
	a.audit(r.Context(), in.TenantID, id, "auth.login.success", "user", &uid, nil)
	_ = tid
	writeJSON(w, 200, map[string]any{"access_token": access, "refresh_token": refresh, "token_type": "Bearer", "expires_in": 900})
}

type createUserRequest struct {
	Email     string `json:"email"`
	Password  string `json:"password"`
	FirstName string `json:"first_name"`
	LastName  string `json:"last_name"`
}

func (a *App) createUser(w http.ResponseWriter, r *http.Request) {
	var in createUserRequest
	if !decode(w, r, &in) {
		return
	}
	if in.Email == "" || in.Password == "" || in.FirstName == "" || in.LastName == "" {
		fail(w, 400, "VALIDATION_ERROR", "email, password, first_name and last_name are required")
		return
	}
	ph, err := bcrypt.GenerateFromPassword([]byte(in.Password), bcrypt.DefaultCost)
	if err != nil {
		fail(w, 500, "HASH_ERROR", "Could not hash password")
		return
	}
	userID := uuid.New()
	_, err = a.db.Exec(r.Context(), `INSERT INTO users(id,email,password_hash,first_name,last_name) VALUES($1,$2,$3,$4,$5)`, userID, in.Email, string(ph), in.FirstName, in.LastName)
	if err != nil {
		fail(w, 409, "USER_EXISTS", "Email may already exist")
		return
	}
	c := claims(r)
	_, err = a.db.Exec(r.Context(), `INSERT INTO tenant_memberships(tenant_id,user_id) VALUES($1,$2)`, c.TenantID, userID)
	if err != nil {
		fail(w, 500, "DATABASE_ERROR", "Could not create membership")
		return
	}
	a.audit(r.Context(), c.TenantID, c.UserID, "user.created", "user", &userID, map[string]string{"email": in.Email})
	writeJSON(w, 201, map[string]any{"id": userID, "email": in.Email, "first_name": in.FirstName, "last_name": in.LastName, "status": "active"})
}
func (a *App) listUsers(w http.ResponseWriter, r *http.Request) {
	c := claims(r)
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	size, _ := strconv.Atoi(r.URL.Query().Get("page_size"))
	if page < 1 {
		page = 1
	}
	if size < 1 {
		size = 20
	}
	if size > 100 {
		size = 100
	}
	search := "%" + strings.ToLower(r.URL.Query().Get("search")) + "%"
	off := (page - 1) * size
	rows, err := a.db.Query(r.Context(), `SELECT u.id,u.email,u.first_name,u.last_name,u.status,u.created_at FROM users u JOIN tenant_memberships m ON m.user_id=u.id WHERE m.tenant_id=$1 AND u.deleted_at IS NULL AND (lower(u.email) LIKE $2 OR lower(u.first_name||' '||u.last_name) LIKE $2) ORDER BY u.created_at DESC LIMIT $3 OFFSET $4`, c.TenantID, search, size, off)
	if err != nil {
		fail(w, 500, "DATABASE_ERROR", "Database error")
		return
	}
	defer rows.Close()
	out := []any{}
	for rows.Next() {
		var id uuid.UUID
		var email, fn, ln, status string
		var created time.Time
		if rows.Scan(&id, &email, &fn, &ln, &status, &created) == nil {
			out = append(out, map[string]any{"id": id, "email": email, "first_name": fn, "last_name": ln, "status": status, "created_at": created})
		}
	}
	var total int
	_ = a.db.QueryRow(r.Context(), `SELECT count(*) FROM users u JOIN tenant_memberships m ON m.user_id=u.id WHERE m.tenant_id=$1 AND u.deleted_at IS NULL AND (lower(u.email) LIKE $2 OR lower(u.first_name||' '||u.last_name) LIKE $2)`, c.TenantID, search).Scan(&total)
	writeJSON(w, 200, map[string]any{"data": out, "pagination": map[string]int{"page": page, "page_size": size, "total": total}})
}
func (a *App) deleteUser(w http.ResponseWriter, r *http.Request) {
	c := claims(r)
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		fail(w, 404, "NOT_FOUND", "Resource not found")
		return
	}
	res, err := a.db.Exec(r.Context(), `UPDATE users u SET deleted_at=now(),updated_at=now() WHERE u.id=$1 AND EXISTS(SELECT 1 FROM tenant_memberships m WHERE m.user_id=u.id AND m.tenant_id=$2) AND u.deleted_at IS NULL`, id, c.TenantID)
	if err != nil || res.RowsAffected() == 0 {
		fail(w, 404, "NOT_FOUND", "Resource not found")
		return
	}
	a.audit(r.Context(), c.TenantID, c.UserID, "user.soft_deleted", "user", &id, nil)
	w.WriteHeader(http.StatusNoContent)
}

func (a *App) createRole(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name        string `json:"name"`
		Description string `json:"description"`
	}
	if !decode(w, r, &in) {
		return
	}
	if strings.TrimSpace(in.Name) == "" {
		fail(w, 400, "VALIDATION_ERROR", "name is required")
		return
	}
	c := claims(r)
	id := uuid.New()
	_, err := a.db.Exec(r.Context(), `INSERT INTO roles(id,tenant_id,name,description) VALUES($1,$2,$3,$4)`, id, c.TenantID, in.Name, in.Description)
	if err != nil {
		fail(w, 409, "ROLE_EXISTS", "Role already exists")
		return
	}
	writeJSON(w, 201, map[string]any{"id": id, "tenant_id": c.TenantID, "name": in.Name, "description": in.Description})
}
func (a *App) assignRole(w http.ResponseWriter, r *http.Request) {
	c := claims(r)
	uid, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		fail(w, 404, "NOT_FOUND", "Resource not found")
		return
	}
	var in struct {
		RoleID string `json:"role_id"`
	}
	if !decode(w, r, &in) {
		return
	}
	rid, err := uuid.Parse(in.RoleID)
	if err != nil {
		fail(w, 400, "VALIDATION_ERROR", "role_id must be UUID")
		return
	}
	_, err = a.db.Exec(r.Context(), `INSERT INTO user_roles(tenant_id,user_id,role_id) SELECT $1,$2,id FROM roles WHERE id=$3 AND tenant_id=$1 ON CONFLICT DO NOTHING`, c.TenantID, uid, rid)
	if err != nil {
		fail(w, 500, "DATABASE_ERROR", "Could not assign role")
		return
	}
	a.audit(r.Context(), c.TenantID, c.UserID, "user.role_assigned", "user", &uid, map[string]string{"role_id": rid.String()})
	writeJSON(w, 200, map[string]string{"status": "assigned"})
}
func (a *App) auditList(w http.ResponseWriter, r *http.Request) {
	c := claims(r)
	rows, err := a.db.Query(r.Context(), `SELECT id,actor_user_id,action,target_type,target_id,metadata,created_at FROM audit_logs WHERE tenant_id=$1 ORDER BY created_at DESC LIMIT 100`, c.TenantID)
	if err != nil {
		fail(w, 500, "DATABASE_ERROR", "Database error")
		return
	}
	defer rows.Close()
	out := []any{}
	for rows.Next() {
		var id, actor uuid.UUID
		var action, target string
		var targetID *uuid.UUID
		var meta []byte
		var at time.Time
		if rows.Scan(&id, &actor, &action, &target, &targetID, &meta, &at) == nil {
			out = append(out, map[string]any{"id": id, "actor_user_id": actor, "action": action, "target_type": target, "target_id": targetID, "metadata": json.RawMessage(meta), "created_at": at})
		}
	}
	writeJSON(w, 200, map[string]any{"data": out})
}

func main() {
	ctx := context.Background()

	dsn := env(
		"DATABASE_URL",
		"postgres://app:password@localhost:5432/appdb?sslmode=disable",
	)

	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		log.Fatal(err)
	}

	cfg.MaxConns = 20

	db, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		log.Fatal(err)
	}
	defer db.Close()

	if err := db.Ping(ctx); err != nil {
		log.Fatal(err)
	}

	app := &App{
		db:        db,
		jwtSecret: []byte(env("JWT_SECRET", "change-me-in-production")),
	}

	mux := http.NewServeMux()

	mux.HandleFunc("GET /health", app.health)
	mux.HandleFunc("POST /api/v1/auth/login", app.login)

	protected := func(
		method string,
		path string,
		permission string,
		handler http.HandlerFunc,
	) {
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

	protected(
		"POST",
		"/api/v1/users",
		"user:create",
		app.createUser,
	)

	protected(
		"GET",
		"/api/v1/users",
		"user:read",
		app.listUsers,
	)

	protected(
		"DELETE",
		"/api/v1/users/{id}",
		"user:delete",
		app.deleteUser,
	)

	protected(
		"POST",
		"/api/v1/roles",
		"role:create",
		app.createRole,
	)

	protected(
		"POST",
		"/api/v1/users/{id}/roles",
		"role:assign",
		app.assignRole,
	)

	protected(
		"GET",
		"/api/v1/audit-logs",
		"audit:read",
		app.auditList,
	)

	address := env("HTTP_ADDR", ":8080")

	log.Printf("listening on %s", address)

	if err := http.ListenAndServe(address, mux); err != nil {
		log.Fatal(err)
	}
}

//var _ = fmt.Sprintf
//var _ = pgx.ErrNoRows
