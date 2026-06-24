"""
Deliberately Vulnerable API for Security Testing.

WARNING: This API is INTENTIONALLY insecure. It is designed for testing
the API Security Framework in a controlled environment.

NEVER deploy this in production or expose it to the internet.

Vulnerabilities included:
- Weak JWT secret (HS256 with "supersecret")
- No signature validation on some endpoints
- IDOR on user and order resources
- SQL injection in search endpoint
- XSS reflection in error messages
- No rate limiting
- Sensitive data in responses (passwords, tokens)
- Verbose error messages with stack traces
- Missing security headers
- CORS wildcard
- Debug endpoint exposed
- Week 2: Logout that doesn't invalidate tokens
- Week 2: Refresh token reuse (no rotation)
- Week 2: Default admin credentials (admin/admin)
- Week 2: Session fixation via X-Session-ID
- Week 2: No account lockout
- Week 2: Credential enumeration via different error messages
- Week 4: No rate limiting on any endpoint
- Week 4: PII in user responses (SSN, credit card, API keys)
- Week 4: TRACE method enabled
- Week 4: CORS reflects arbitrary origins with credentials
- Week 4: Missing security headers (no HSTS, CSP, X-Frame-Options)
- Week 4: Verbose error messages with stack traces in debug mode
- Week 4: .env and config endpoint exposed
- Week 4: Server version header disclosure
"""

import os
import jwt
import time
import sqlite3
import json
import hashlib
from functools import wraps
from flask import Flask, request, jsonify, g, make_response

app = Flask(__name__)

# --- VULNERABILITY: Weak JWT secret ---
JWT_SECRET = "supersecret"
JWT_ALGORITHM = "HS256"

# --- VULNERABILITY: Tokens are never invalidated ---
# This set would normally track revoked tokens; it's intentionally ignored
_revoked_tokens = set()
_refresh_tokens = {}   # refresh_token -> user_id mapping (never expires)
_active_sessions = {}  # user_id -> list of session tokens

# --- Database setup ---
DB_PATH = os.path.join(os.path.dirname(__file__), "vuln_app.db")


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(exception):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    """Initialize database with sample data."""
    db = sqlite3.connect(DB_PATH)
    db.execute("""CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY,
        username TEXT UNIQUE,
        password TEXT,
        email TEXT,
        role TEXT DEFAULT 'user',
        api_key TEXT,
        ssn TEXT,
        credit_card TEXT
    )""")
    db.execute("""CREATE TABLE IF NOT EXISTS orders (
        id INTEGER PRIMARY KEY,
        user_id INTEGER,
        product TEXT,
        amount REAL,
        status TEXT,
        FOREIGN KEY (user_id) REFERENCES users(id)
    )""")
    db.execute("""CREATE TABLE IF NOT EXISTS login_attempts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT,
        success INTEGER,
        ip_address TEXT,
        timestamp REAL
    )""")

    # Sample users (VULNERABILITY: passwords stored in plaintext)
    # VULNERABILITY Week 2: admin/admin default credentials
    users = [
        (1, "admin", "admin", "admin@company.internal", "admin",
         "sk-admin-key-12345", "123-45-6789", "4111111111111111"),
        (2, "john", "password123", "john@example.com", "user",
         "sk-user-key-67890", "987-65-4321", "5500000000000004"),
        (3, "jane", "jane2024", "jane@example.com", "user",
         "sk-user-key-11111", "555-12-3456", "340000000000009"),
        (4, "bob", "bobpass", "bob@example.com", "user",
         "sk-user-key-22222", "111-22-3333", "6011000000000004"),
        (5, "attacker", "hack3r", "attacker@evil.com", "user",
         "sk-user-key-99999", None, None),
    ]
    for u in users:
        try:
            db.execute(
                "INSERT INTO users (id,username,password,email,role,api_key,ssn,credit_card) "
                "VALUES (?,?,?,?,?,?,?,?)", u
            )
        except sqlite3.IntegrityError:
            pass

    orders = [
        (1, 1, "Enterprise License", 9999.99, "completed"),
        (2, 2, "Basic Plan", 29.99, "completed"),
        (3, 2, "Premium Addon", 49.99, "pending"),
        (4, 3, "Basic Plan", 29.99, "completed"),
        (5, 4, "Team Plan", 99.99, "cancelled"),
    ]
    for o in orders:
        try:
            db.execute(
                "INSERT INTO orders (id,user_id,product,amount,status) VALUES (?,?,?,?,?)", o
            )
        except sqlite3.IntegrityError:
            pass

    db.commit()
    db.close()


# --- VULNERABILITY: Broken JWT validation ---
def create_token(user_id, username, role):
    payload = {
        "user_id": user_id,
        "username": username,
        "role": role,
        "iat": int(time.time()),
        "exp": int(time.time()) + 3600,
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)


def create_refresh_token(user_id):
    """VULNERABILITY: Refresh tokens never expire and are not rotated."""
    refresh = hashlib.sha256(f"{user_id}-{time.time()}".encode()).hexdigest()
    _refresh_tokens[refresh] = user_id
    return refresh


def require_auth(f):
    """VULNERABILITY: Does not properly validate JWT signatures in all cases."""
    @wraps(f)
    def decorated(*args, **kwargs):
        token = None
        auth_header = request.headers.get("Authorization", "")

        if auth_header.startswith("Bearer "):
            token = auth_header[7:]

        if not token:
            return jsonify({"error": "Missing authentication token"}), 401

        # VULNERABILITY: Does not check _revoked_tokens (post-logout replay)
        try:
            # VULNERABILITY: Accepts 'none' algorithm
            # VULNERABILITY: Does not check expiration properly
            decoded = jwt.decode(
                token,
                JWT_SECRET,
                algorithms=[JWT_ALGORITHM, "none"],  # BUG: allows 'none'
                options={"verify_exp": False},         # BUG: doesn't verify expiration
            )
            g.current_user = decoded
        except jwt.InvalidTokenError:
            # VULNERABILITY: Try decoding without verification as fallback
            try:
                decoded = jwt.decode(token, options={"verify_signature": False})
                g.current_user = decoded
            except Exception:
                return jsonify({"error": "Invalid token"}), 401

        return f(*args, **kwargs)
    return decorated


# --- VULNERABILITY: CORS Wildcard ---
@app.after_request
def add_cors(response):
    origin = request.headers.get("Origin", "*")
    response.headers["Access-Control-Allow-Origin"] = origin  # Reflects any origin
    response.headers["Access-Control-Allow-Credentials"] = "true"
    response.headers["Access-Control-Allow-Headers"] = "*"
    response.headers["Access-Control-Allow-Methods"] = "*"
    # VULNERABILITY: No security headers
    return response


# ==================== ENDPOINTS ====================

@app.route("/api/auth/login", methods=["POST"])
def login():
    """Login endpoint - no rate limiting, credential enumeration."""
    data = request.get_json(silent=True) or {}
    username = data.get("username", "")
    password = data.get("password", "")

    if not username or not password:
        return jsonify({"error": "Username and password required"}), 400

    db = get_db()

    # VULNERABILITY Week 2: No account lockout - just log the attempt
    ip = request.headers.get("X-Forwarded-For", request.remote_addr)
    db.execute(
        "INSERT INTO login_attempts (username, success, ip_address, timestamp) VALUES (?,?,?,?)",
        (username, 0, ip, time.time())
    )
    db.commit()

    # VULNERABILITY Week 2: Credential enumeration via different messages
    user = db.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()

    if not user:
        # VULNERABILITY: Different error message reveals user doesn't exist
        return jsonify({"error": "User not found"}), 401

    if user["password"] != password:
        # VULNERABILITY: Different error for wrong password vs wrong user
        return jsonify({"error": "Incorrect password"}), 401

    # Update login attempt as successful
    db.execute(
        "UPDATE login_attempts SET success=1 WHERE id=(SELECT MAX(id) FROM login_attempts WHERE username=?)",
        (username,)
    )
    db.commit()

    token = create_token(user["id"], user["username"], user["role"])
    refresh = create_refresh_token(user["id"])

    # VULNERABILITY Week 2: Track session but never limit concurrent sessions
    if user["id"] not in _active_sessions:
        _active_sessions[user["id"]] = []
    _active_sessions[user["id"]].append(token)

    resp = make_response(jsonify({
        "token": token,
        "refresh_token": refresh,
        "user_id": user["id"],
        "role": user["role"],
        # VULNERABILITY: Returns sensitive data
        "api_key": user["api_key"],
    }))

    # VULNERABILITY Week 2: Session fixation - accepts X-Session-ID from client
    session_id = request.headers.get("X-Session-ID")
    if session_id:
        # Accepts client-provided session ID without regeneration
        resp.set_cookie("session_id", session_id, httponly=False, secure=False, samesite=None)
    else:
        resp.set_cookie("session_id", hashlib.md5(token.encode()).hexdigest(),
                        httponly=False, secure=False, samesite=None)

    return resp


@app.route("/api/auth/logout", methods=["POST"])
@require_auth
def logout():
    """VULNERABILITY Week 2: Logout does NOT invalidate the token."""
    token = request.headers.get("Authorization", "")[7:]

    # BUG: We add to _revoked_tokens but require_auth NEVER checks it
    _revoked_tokens.add(token)

    return jsonify({
        "message": "Logged out successfully",
        "note": "Token has been invalidated"  # Lie - it hasn't really
    })


@app.route("/api/auth/refresh", methods=["POST"])
def refresh_token():
    """VULNERABILITY Week 2: Refresh token is never rotated or expired."""
    data = request.get_json(silent=True) or {}
    refresh = data.get("refresh_token", "")

    if not refresh:
        return jsonify({"error": "Refresh token required"}), 400

    user_id = _refresh_tokens.get(refresh)
    if user_id is None:
        return jsonify({"error": "Invalid refresh token"}), 401

    db = get_db()
    user = db.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()

    if not user:
        return jsonify({"error": "User not found"}), 404

    # VULNERABILITY: Same refresh token can be reused indefinitely
    # VULNERABILITY: No rotation - old refresh token stays valid
    new_token = create_token(user["id"], user["username"], user["role"])

    return jsonify({
        "token": new_token,
        "refresh_token": refresh,  # VULNERABILITY: Returns same refresh token
        "user_id": user["id"],
    })


@app.route("/api/auth/sessions", methods=["GET"])
@require_auth
def list_sessions():
    """VULNERABILITY Week 2: Shows all active sessions, no limit enforced."""
    user_id = g.current_user.get("user_id")
    sessions = _active_sessions.get(user_id, [])
    return jsonify({
        "user_id": user_id,
        "active_sessions": len(sessions),
        "sessions": sessions[-10:],  # Last 10
    })


@app.route("/api/users", methods=["GET"])
@require_auth
def list_users():
    """VULNERABILITY: Returns all user data including sensitive fields."""
    db = get_db()
    users = db.execute("SELECT * FROM users").fetchall()

    return jsonify({
        "users": [
            {
                "id": u["id"],
                "username": u["username"],
                "email": u["email"],
                "role": u["role"],
                # VULNERABILITY: Exposing sensitive data
                "password": u["password"],
                "api_key": u["api_key"],
                "ssn": u["ssn"],
                "credit_card": u["credit_card"],
            }
            for u in users
        ]
    })


@app.route("/api/users/<int:user_id>", methods=["GET"])
@require_auth
def get_user(user_id):
    """VULNERABILITY: No authorization check - any user can view any other user (IDOR)."""
    db = get_db()
    user = db.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()

    if not user:
        return jsonify({"error": f"User {user_id} not found"}), 404

    return jsonify({
        "id": user["id"],
        "username": user["username"],
        "email": user["email"],
        "role": user["role"],
        "password": user["password"],  # VULNERABILITY
        "api_key": user["api_key"],    # VULNERABILITY
    })


@app.route("/api/users/<int:user_id>", methods=["PUT"])
@require_auth
def update_user(user_id):
    """VULNERABILITY: No authorization check on update."""
    data = request.get_json(silent=True) or {}

    db = get_db()
    user = db.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()

    if not user:
        return jsonify({"error": "User not found"}), 404

    # VULNERABILITY: Any authenticated user can update any other user
    if "role" in data:
        db.execute("UPDATE users SET role=? WHERE id=?", (data["role"], user_id))
    if "email" in data:
        db.execute("UPDATE users SET email=? WHERE id=?", (data["email"], user_id))
    db.commit()

    return jsonify({"message": "User updated", "user_id": user_id})


@app.route("/api/users/<int:user_id>", methods=["DELETE"])
@require_auth
def delete_user(user_id):
    """VULNERABILITY: No authorization check on delete."""
    db = get_db()
    db.execute("DELETE FROM users WHERE id=?", (user_id,))
    db.commit()
    return jsonify({"message": f"User {user_id} deleted"}), 200


@app.route("/api/users", methods=["POST"])
@require_auth
def create_user():
    """Create user - vulnerable to type confusion."""
    data = request.get_json(silent=True)

    if not data:
        return jsonify({"error": "Invalid JSON body"}), 400

    username = data.get("username")
    email = data.get("email")
    password = data.get("password")

    if not username or not isinstance(username, str):
        # VULNERABILITY: Verbose error with type info
        return jsonify({
            "error": f"Invalid username: expected string, got {type(username).__name__}",
            "received_value": str(username),
        }), 400

    db = get_db()
    try:
        db.execute(
            "INSERT INTO users (username, email, password, role) VALUES (?,?,?,?)",
            (username, email, password, "user")
        )
        db.commit()
        return jsonify({"message": "User created", "username": username}), 201
    except sqlite3.IntegrityError:
        return jsonify({"error": f"User '{username}' already exists"}), 409


@app.route("/api/orders", methods=["GET"])
@require_auth
def list_orders():
    """VULNERABILITY: Returns all orders, not filtered by user."""
    db = get_db()
    orders = db.execute("SELECT * FROM orders").fetchall()

    return jsonify({
        "orders": [
            {
                "id": o["id"],
                "user_id": o["user_id"],
                "product": o["product"],
                "amount": o["amount"],
                "status": o["status"],
            }
            for o in orders
        ]
    })


@app.route("/api/orders/<int:order_id>", methods=["GET"])
@require_auth
def get_order(order_id):
    """VULNERABILITY: IDOR - no authorization check."""
    db = get_db()
    order = db.execute("SELECT * FROM orders WHERE id=?", (order_id,)).fetchone()

    if not order:
        return jsonify({"error": "Order not found"}), 404

    return jsonify({
        "id": order["id"],
        "user_id": order["user_id"],
        "product": order["product"],
        "amount": order["amount"],
        "status": order["status"],
    })


@app.route("/api/search", methods=["GET"])
@require_auth
def search():
    """VULNERABILITY: SQL injection in search query."""
    query = request.args.get("q", "")

    if not query:
        return jsonify({"error": "Search query required (?q=term)"}), 400

    db = get_db()
    try:
        # VULNERABILITY: Direct string concatenation in SQL
        sql = f"SELECT id, username, email FROM users WHERE username LIKE '%{query}%' OR email LIKE '%{query}%'"
        results = db.execute(sql).fetchall()

        return jsonify({
            "query": query,
            "results": [dict(r) for r in results],
            "count": len(results),
        })
    except Exception as e:
        # VULNERABILITY: Verbose error with SQL details
        return jsonify({
            "error": "Search failed",
            "details": str(e),
            "query_attempted": sql,
        }), 500


@app.route("/api/admin/users", methods=["GET"])
@require_auth
def admin_users():
    """Admin endpoint - VULNERABILITY: no role check."""
    db = get_db()
    users = db.execute("SELECT * FROM users").fetchall()

    return jsonify({
        "admin_panel": True,
        "total_users": len(users),
        "users": [
            {
                "id": u["id"],
                "username": u["username"],
                "password": u["password"],
                "role": u["role"],
                "api_key": u["api_key"],
                "ssn": u["ssn"],
            }
            for u in users
        ],
        "database_path": DB_PATH,  # VULNERABILITY: Internal path exposure
        "server_config": {
            "jwt_secret": JWT_SECRET,  # VULNERABILITY: Secret in response
            "debug_mode": True,
        }
    })


@app.route("/api/debug", methods=["GET"])
def debug_info():
    """VULNERABILITY: Debug endpoint with no auth required."""
    return jsonify({
        "debug": True,
        "environment": dict(os.environ),  # VULNERABILITY: Env vars exposed
        "python_version": os.sys.version,
        "database": DB_PATH,
        "jwt_secret": JWT_SECRET,
        "server_ip": "192.168.1.100",  # VULNERABILITY: Internal IP
    })


@app.route("/api/config", methods=["GET"])
def config_endpoint():
    """VULNERABILITY: Config exposed without auth."""
    return jsonify({
        "database_host": "192.168.1.50",
        "database_name": "production_db",
        "database_user": "db_admin",
        "database_password": "Pr0d_P@ssw0rd!",  # VULNERABILITY
        "redis_url": "redis://192.168.1.51:6379",
        "secret_key": JWT_SECRET,
    })


@app.route("/api/profile", methods=["GET"])
@require_auth
def profile():
    """Returns current user profile."""
    user = g.current_user
    db = get_db()
    db_user = db.execute(
        "SELECT * FROM users WHERE id=?", (user.get("user_id"),)
    ).fetchone()

    if not db_user:
        return jsonify({"error": "User not found"}), 404

    return jsonify({
        "id": db_user["id"],
        "username": db_user["username"],
        "email": db_user["email"],
        "role": db_user["role"],
        "password": db_user["password"],  # VULNERABILITY
    })


@app.route("/api/echo", methods=["POST"])
def echo():
    """VULNERABILITY: Reflects input without sanitization (XSS if rendered)."""
    data = request.get_json(silent=True) or {}
    message = data.get("message", "")

    # Reflects user input directly
    return f"<html><body><p>You said: {message}</p></body></html>", 200, {
        "Content-Type": "text/html"
    }


@app.route("/api/health", methods=["GET"])
def health_check():
    """Health check endpoint - no auth required."""
    return jsonify({"status": "healthy", "timestamp": time.time()})


@app.route("/", methods=["GET"])
def index():
    return jsonify({
        "name": "Vulnerable API v1.0",
        "description": "Deliberately vulnerable API for security testing",
        "endpoints": [
            "POST /api/auth/login",
            "POST /api/auth/logout",
            "POST /api/auth/refresh",
            "GET  /api/auth/sessions",
            "GET  /api/users",
            "GET  /api/users/<id>",
            "POST /api/users",
            "PUT  /api/users/<id>",
            "DELETE /api/users/<id>",
            "GET  /api/orders",
            "GET  /api/orders/<id>",
            "GET  /api/search?q=<query>",
            "GET  /api/admin/users",
            "GET  /api/profile",
            "POST /api/echo",
            "GET  /api/debug",
            "GET  /api/config",
            "GET  /api/health",
        ],
        "test_credentials": {
            "username": "john",
            "password": "password123"
        }
    })


# --- OpenAPI spec generation ---
@app.route("/api/openapi.json", methods=["GET"])
def openapi_spec():
    """Returns OpenAPI spec for the API."""
    spec = {
        "openapi": "3.0.0",
        "info": {"title": "Vulnerable API", "version": "1.0.0"},
        "servers": [{"url": "http://localhost:5000"}],
        "paths": {
            "/api/auth/login": {
                "post": {
                    "operationId": "login",
                    "tags": ["auth"],
                    "requestBody": {
                        "content": {"application/json": {
                            "schema": {
                                "type": "object",
                                "properties": {
                                    "username": {"type": "string"},
                                    "password": {"type": "string"}
                                }
                            }
                        }}
                    },
                    "responses": {"200": {"description": "Login successful"}}
                }
            },
            "/api/auth/logout": {
                "post": {
                    "operationId": "logout",
                    "tags": ["auth"],
                    "security": [{"bearerAuth": []}],
                    "responses": {"200": {"description": "Logout successful"}}
                }
            },
            "/api/auth/refresh": {
                "post": {
                    "operationId": "refreshToken",
                    "tags": ["auth"],
                    "requestBody": {
                        "content": {"application/json": {
                            "schema": {
                                "type": "object",
                                "properties": {
                                    "refresh_token": {"type": "string"}
                                }
                            }
                        }}
                    },
                    "responses": {"200": {"description": "Token refreshed"}}
                }
            },
            "/api/auth/sessions": {
                "get": {
                    "operationId": "listSessions",
                    "tags": ["auth"],
                    "security": [{"bearerAuth": []}],
                    "responses": {"200": {"description": "Active sessions"}}
                }
            },
            "/api/users": {
                "get": {
                    "operationId": "listUsers",
                    "tags": ["users"],
                    "security": [{"bearerAuth": []}],
                    "responses": {"200": {"description": "User list"}}
                },
                "post": {
                    "operationId": "createUser",
                    "tags": ["users"],
                    "security": [{"bearerAuth": []}],
                    "requestBody": {
                        "content": {"application/json": {
                            "schema": {
                                "type": "object",
                                "properties": {
                                    "username": {"type": "string"},
                                    "email": {"type": "string"},
                                    "password": {"type": "string"}
                                }
                            }
                        }}
                    },
                    "responses": {"201": {"description": "User created"}}
                }
            },
            "/api/users/{id}": {
                "get": {
                    "operationId": "getUser",
                    "tags": ["users"],
                    "security": [{"bearerAuth": []}],
                    "parameters": [{"name": "id", "in": "path", "required": True, "schema": {"type": "integer"}}],
                    "responses": {"200": {"description": "User details"}}
                },
                "put": {
                    "operationId": "updateUser",
                    "tags": ["users"],
                    "security": [{"bearerAuth": []}],
                    "parameters": [{"name": "id", "in": "path", "required": True, "schema": {"type": "integer"}}],
                    "responses": {"200": {"description": "User updated"}}
                },
                "delete": {
                    "operationId": "deleteUser",
                    "tags": ["users"],
                    "security": [{"bearerAuth": []}],
                    "parameters": [{"name": "id", "in": "path", "required": True, "schema": {"type": "integer"}}],
                    "responses": {"200": {"description": "User deleted"}}
                }
            },
            "/api/orders": {
                "get": {
                    "operationId": "listOrders",
                    "tags": ["orders"],
                    "security": [{"bearerAuth": []}],
                    "responses": {"200": {"description": "Order list"}}
                }
            },
            "/api/orders/{id}": {
                "get": {
                    "operationId": "getOrder",
                    "tags": ["orders"],
                    "security": [{"bearerAuth": []}],
                    "parameters": [{"name": "id", "in": "path", "required": True, "schema": {"type": "integer"}}],
                    "responses": {"200": {"description": "Order details"}}
                }
            },
            "/api/search": {
                "get": {
                    "operationId": "search",
                    "tags": ["search"],
                    "security": [{"bearerAuth": []}],
                    "parameters": [{"name": "q", "in": "query", "required": True, "schema": {"type": "string"}}],
                    "responses": {"200": {"description": "Search results"}}
                }
            },
            "/api/admin/users": {
                "get": {
                    "operationId": "adminUsers",
                    "tags": ["admin"],
                    "security": [{"bearerAuth": []}],
                    "responses": {"200": {"description": "Admin user list"}}
                }
            },
            "/api/health": {
                "get": {
                    "operationId": "healthCheck",
                    "tags": ["system"],
                    "responses": {"200": {"description": "Health status"}}
                }
            },
        },
        "components": {
            "securitySchemes": {
                "bearerAuth": {"type": "http", "scheme": "bearer", "bearerFormat": "JWT"}
            }
        }
    }
    return jsonify(spec)


# ==========================================================================
# Week 4: Rate Limit, Data Exposure, and Security Header Test Surfaces
# ==========================================================================

@app.after_request
def add_vulnerable_headers(response):
    """
    VULNERABILITY Week 4: Missing security headers + CORS misconfiguration.
    - No X-Content-Type-Options
    - No X-Frame-Options
    - No Strict-Transport-Security
    - No Content-Security-Policy
    - Server version disclosure
    - CORS reflects arbitrary origins with credentials
    """
    # VULNERABILITY: Server version disclosure
    response.headers["Server"] = "Werkzeug/2.3.7 Python/3.10.12"

    # VULNERABILITY: CORS reflects any origin with credentials
    origin = request.headers.get("Origin", "")
    if origin:
        response.headers["Access-Control-Allow-Origin"] = origin
        response.headers["Access-Control-Allow-Credentials"] = "true"
        response.headers["Access-Control-Allow-Methods"] = "GET, POST, PUT, DELETE, PATCH, OPTIONS, TRACE"
        response.headers["Access-Control-Allow-Headers"] = "Content-Type, Authorization, X-Forwarded-For"
    else:
        response.headers["Access-Control-Allow-Origin"] = "*"

    # VULNERABILITY: No security headers set (intentionally absent):
    # - X-Content-Type-Options: nosniff
    # - X-Frame-Options: DENY
    # - Strict-Transport-Security
    # - Content-Security-Policy
    # - Referrer-Policy
    # - Permissions-Policy

    return response


@app.route("/api/trace", methods=["TRACE"])
@app.route("/api/users", methods=["TRACE"])
def handle_trace():
    """VULNERABILITY Week 4: TRACE method enabled (XST attack surface)."""
    # Reflect the entire request back (classic TRACE behavior)
    return jsonify({
        "method": "TRACE",
        "headers": dict(request.headers),
        "path": request.path,
        "body": request.get_data(as_text=True),
    }), 200


@app.route("/.env", methods=["GET"])
def dotenv_file():
    """VULNERABILITY Week 4: .env file exposed."""
    return (
        "# Application Configuration\n"
        "DATABASE_URL=sqlite:///vuln_app.db\n"
        "JWT_SECRET=supersecret\n"
        "ADMIN_PASSWORD=admin\n"
        "DEBUG=true\n"
        "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n"
        "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n"
        "REDIS_URL=redis://localhost:6379/0\n"
        "SMTP_PASSWORD=mailpass123\n"
    ), 200, {"Content-Type": "text/plain"}


@app.route("/api/version", methods=["GET"])
def api_version():
    """VULNERABILITY Week 4: Version endpoint discloses internals."""
    import sys
    return jsonify({
        "api_version": "1.0.0-beta",
        "python_version": sys.version,
        "framework": "Flask 3.0.0",
        "database": "SQLite 3.39.0",
        "debug_mode": True,
        "environment": "development",
        "server_hostname": "vuln-api-server-01",
        "internal_ip": "10.0.1.42",
    })


@app.route("/api/v1/users", methods=["GET"])
def api_v1_users():
    """
    VULNERABILITY Week 4: Old API version returns MORE data than current.
    v1 returns all fields including sensitive ones.
    """
    db = get_db()
    users = db.execute("SELECT * FROM users").fetchall()
    return jsonify([
        {
            "id": u["id"],
            "username": u["username"],
            "password": u["password"],  # v1 leaks passwords!
            "email": u["email"],
            "role": u["role"],
            "api_key": u["api_key"],
            "ssn": u["ssn"],
            "credit_card": u["credit_card"],
            "internal_notes": "Legacy v1 endpoint - deprecated",
        }
        for u in users
    ])


if __name__ == "__main__":
    init_db()
    print("\n=== Vulnerable API Server ===")
    print("WARNING: This API is INTENTIONALLY insecure!")
    print("Test credentials: john / password123")
    print("Default admin:    admin / admin")
    print("Running on http://localhost:5000\n")
    app.run(host="0.0.0.0", port=5000, debug=True)
