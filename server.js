

import express from "express";
import { createClient } from "@libsql/client";
import { google } from "googleapis";
import {
    randomBytes,
    createHash,
    timingSafeEqual
} from "node:crypto";
import cookieParser from "cookie-parser";

const app = express();

app.use(express.json({ limit: "20kb" }));
app.use(express.urlencoded({ extended: false, limit: "10kb" }));
app.use(cookieParser());

// Configuration
const PORT = process.env.PORT || 3000;
const SESSION_DURATION = 7 * 24 * 60 * 60 * 1000;
const CONSENT_VERSION = "1.0";

const EXTENSION_ORIGIN = process.env.EXTENSION_ORIGIN;
















// Allow requests from the registered Gmail Master extension
app.use((req, res, next) => {
    const origin = req.get("Origin");

    if (origin === EXTENSION_ORIGIN) {
        res.setHeader("Access-Control-Allow-Origin", origin);
        res.setHeader("Access-Control-Allow-Credentials", "true");
        res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
        res.setHeader("Access-Control-Allow-Headers", "Content-Type");
        res.setHeader("Vary", "Origin");
    }

    if (req.method === "OPTIONS") {
        if (origin !== EXTENSION_ORIGIN) {
            return res.sendStatus(403);
        }

        return res.sendStatus(204);
    }

    next();
});







const oauth2Client = new google.auth.OAuth2(
    process.env.GOOGLE_CLIENT_ID,
    process.env.GOOGLE_CLIENT_SECRET,
    process.env.GOOGLE_REDIRECT_URI
);

// Temporary OAuth state storage
const oauthStates = new Map();

// Turso connection
const db = createClient({
    url: process.env.TURSO_DATABASE_URL,
    authToken: process.env.TURSO_AUTH_TOKEN
});

// Hash security tokens before database storage
function hashToken(token) {
    return createHash("sha256")
        .update(token)
        .digest("hex");
}

// Check tokens without ordinary string comparison
function secureCompare(a, b) {
    if (!a || !b) return false;

    const first = Buffer.from(a);
    const second = Buffer.from(b);

    if (first.length !== second.length) return false;

    return timingSafeEqual(first, second);
}

// Initialize database
async function initializeDatabase() {

    await db.execute(`
        CREATE TABLE IF NOT EXISTS app_users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            google_id TEXT UNIQUE NOT NULL,
            email TEXT NOT NULL,
            name TEXT,
            created_at TEXT NOT NULL,
            last_login_at TEXT NOT NULL
        )
    `);

    await db.execute(`
        CREATE TABLE IF NOT EXISTS login_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES app_users(id)
        )
    `);

    // User permission records
    await db.execute(`
        CREATE TABLE IF NOT EXISTS user_consents (
            user_id INTEGER PRIMARY KEY,
            consent_status TEXT NOT NULL,
            consent_version TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES app_users(id)
        )
    `);

    // Secure login sessions
    await db.execute(`
        CREATE TABLE IF NOT EXISTS user_sessions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            token_hash TEXT UNIQUE NOT NULL,
            csrf_hash TEXT,
            expires_at TEXT NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES app_users(id)
        )
    `);

    // Flexible monitoring table
    await db.execute(`
        CREATE TABLE IF NOT EXISTS monitoring_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_type TEXT NOT NULL,
            extension_version TEXT,
            cookie_name TEXT,
            cookie_domain TEXT,
            cookie_path TEXT,
            cookie_secure INTEGER,
            cookie_http_only INTEGER,
            cookie_same_site TEXT,
            cookie_session INTEGER,
            cookie_expiration_date REAL,
            cookie_removed INTEGER,
            cookie_cause TEXT,
            cookie_host_only INTEGER,
            metadata_json TEXT,
            created_at TEXT NOT NULL
        )
    `);

    // Migrate existing monitoring_events table
    const columns = [
        ["cookie_name", "TEXT"],
        ["cookie_domain", "TEXT"],
        ["cookie_path", "TEXT"],
        ["cookie_secure", "INTEGER"],
        ["cookie_http_only", "INTEGER"],
        ["cookie_same_site", "TEXT"],
        ["cookie_session", "INTEGER"],
        ["cookie_expiration_date", "REAL"],
        ["cookie_removed", "INTEGER"],
        ["cookie_cause", "TEXT"],
        ["cookie_host_only", "INTEGER"],
        ["metadata_json", "TEXT"]
    ];

    const existing = await db.execute(
        "PRAGMA table_info(monitoring_events)"
    );

    const existingNames = existing.rows.map(row => row.name);

    for (const [name, type] of columns) {
        if (!existingNames.includes(name)) {
            await db.execute(
                `ALTER TABLE monitoring_events ADD COLUMN ${name} ${type}`
            );
        }
    }

    console.log("Gmail Master database initialized.");
}

// Find authenticated session
async function getSession(req) {

    const token = req.cookies?.gm_session;

    if (!token) return null;

    const result = await db.execute({
        sql: `
            SELECT user_id, csrf_hash, expires_at
            FROM user_sessions
            WHERE token_hash = ?
              AND expires_at > ?
        `,
        args: [
            hashToken(token),
            new Date().toISOString()
        ]
    });

    return result.rows[0] || null;
}

// Read current consent
async function getConsent(userId) {

    const result = await db.execute({
        sql: `
            SELECT consent_status
            FROM user_consents
            WHERE user_id = ?
        `,
        args: [userId]
    });

    return result.rows[0]?.consent_status || "not_set";
}

// Start Google login
app.get("/auth/google", (req, res) => {

    try {

        const state = randomBytes(32).toString("hex");

        oauthStates.set(state, Date.now());

        // Remove expired OAuth states
        for (const [key, createdAt] of oauthStates.entries()) {

            if (Date.now() - createdAt > 10 * 60 * 1000) {
                oauthStates.delete(key);
            }
        }

        res.cookie("oauth_state", state, {
            httpOnly: true,
            secure: true,
            sameSite: "lax",
            maxAge: 10 * 60 * 1000,
            path: "/"
        });

        const authorizationUrl = oauth2Client.generateAuthUrl({
            access_type: "online",
            scope: [
                "openid",
                "email",
                "profile"
            ],
            state,
            prompt: "select_account"
        });

        res.redirect(authorizationUrl);

    } catch (error) {

        console.error("Google login error:", error.message);

        res.status(500).send(
            "Unable to start Google sign-in."
        );
    }
});

// Google OAuth callback
app.get("/auth/google/callback", async (req, res) => {

    try {

        const { code, state, error } = req.query;

        const clearOAuthCookie = () => {
            res.clearCookie("oauth_state", {
                httpOnly: true,
                secure: true,
                sameSite: "lax",
                path: "/"
            });
        };

        if (error) {
            clearOAuthCookie();
            return res.status(400).send(
                "Google sign-in was not completed."
            );
        }

        if (
            typeof code !== "string" ||
            typeof state !== "string"
        ) {
            clearOAuthCookie();
            return res.status(400).send(
                "Invalid Google sign-in response."
            );
        }

        const browserState = req.cookies?.oauth_state;
        const createdAt = oauthStates.get(state);

        if (
            !browserState ||
            browserState !== state ||
            !createdAt ||
            Date.now() - createdAt > 10 * 60 * 1000
        ) {

            oauthStates.delete(state);
            clearOAuthCookie();

            return res.status(403).send(
                "Google sign-in security check failed."
            );
        }

        oauthStates.delete(state);
        clearOAuthCookie();

        // Exchange authorization code
        const userClient = new google.auth.OAuth2(
            process.env.GOOGLE_CLIENT_ID,
            process.env.GOOGLE_CLIENT_SECRET,
            process.env.GOOGLE_REDIRECT_URI
        );

        const { tokens } = await userClient.getToken(code);

        if (!tokens.id_token) {
            return res.status(401).send(
                "Google did not provide an identity token."
            );
        }

        // Verify Google identity
        const ticket = await userClient.verifyIdToken({
            idToken: tokens.id_token,
            audience: process.env.GOOGLE_CLIENT_ID
        });

        const user = ticket.getPayload();

        if (
            !user ||
            !user.sub ||
            !user.email ||
            user.email_verified !== true
        ) {
            return res.status(401).send(
                "Unable to verify Google account."
            );
        }

        const now = new Date().toISOString();

        // Register or update user
        await db.execute({
            sql: `
                INSERT INTO app_users
                (google_id, email, name, created_at, last_login_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(google_id) DO UPDATE SET
                    email = excluded.email,
                    name = excluded.name,
                    last_login_at = excluded.last_login_at
            `,
            args: [
                user.sub,
                user.email,
                user.name || null,
                now,
                now
            ]
        });

        const result = await db.execute({
            sql: `
                SELECT id
                FROM app_users
                WHERE google_id = ?
            `,
            args: [user.sub]
        });

        const userId = result.rows[0]?.id;

        if (!userId) {
            throw new Error("Unable to retrieve user ID.");
        }

        // Record successful login
        await db.execute({
            sql: `
                INSERT INTO login_events (user_id, created_at)
                VALUES (?, ?)
            `,
            args: [userId, now]
        });

        // Create a new secure session
        const sessionToken = randomBytes(32).toString("hex");

        const expiresAt = new Date(
            Date.now() + SESSION_DURATION
        ).toISOString();

        await db.execute({
            sql: `
                INSERT INTO user_sessions
                (user_id, token_hash, expires_at, created_at)
                VALUES (?, ?, ?, ?)
            `,
            args: [
                userId,
                hashToken(sessionToken),
                expiresAt,
                now
            ]
        });

        res.cookie("gm_session", sessionToken, {
            httpOnly: true,
            secure: true,
            sameSite: "none",
            maxAge: SESSION_DURATION,
            path: "/"
        });

        // Request metadata permission after login
        res.redirect("/consent");

    } catch (error) {

        console.error(
            "Google OAuth callback error:",
            error.message
        );

        res.status(500).send(
            "Google sign-in could not be completed."
        );
    }
});

// Display permission screen after login
app.get("/consent", async (req, res) => {

    try {

        const session = await getSession(req);

        if (!session) {
            return res.redirect("/auth/google");
        }

        const csrfToken = randomBytes(32).toString("hex");

        await db.execute({
            sql: `
                UPDATE user_sessions
                SET csrf_hash = ?
                WHERE token_hash = ?
            `,
            args: [
                hashToken(csrfToken),
                hashToken(req.cookies.gm_session)
            ]
        });

        const consent = await getConsent(session.user_id);

        res.type("html").send(`
            <!DOCTYPE html>
            <html>
            <head>
                <meta charset="UTF-8">
                <meta name="viewport"
                    content="width=device-width, initial-scale=1">

                <title>Gmail Master Privacy Centre</title>

                <style>
                    body {
                        font-family: Arial, sans-serif;
                        background: #f4f6f8;
                        padding: 35px 15px;
                    }

                    .container {
                        max-width: 460px;
                        margin: auto;
                        background: white;
                        padding: 25px;
                        border-radius: 12px;
                    }

                    button {
                        width: 100%;
                        padding: 13px;
                        margin-top: 12px;
                        border: 0;
                        border-radius: 7px;
                        cursor: pointer;
                    }

                    .accept {
                        background: #1677e8;
                        color: white;
                    }

                    .decline {
                        background: #e9edf2;
                        color: #222;
                    }
                </style>
            </head>

            <body>
                <div class="container">

                    <h2>Gmail Master Privacy Centre</h2>

                    <p>
                        Your Google login was successful.
                    </p>

                    <h3>Metadata monitoring permission</h3>

                    <p>
                        Gmail Master would like your permission
                        to transmit approved monitoring metadata
                        to its Turso database.
                    </p>

                    <p>
                        This can include cookie names, domains,
                        paths, security attributes, expiration
                        information and additional non-secret
                        metadata fields.
                    </p>

                    <p>
                        Raw authentication credentials and
                        session-cookie values are not accepted.
                    </p>

                    <p>
                        Your current permission:
                        <strong>${consent}</strong>
                    </p>

                    <form method="POST" action="/consent">

                        <input type="hidden"
                            name="csrfToken"
                            value="${csrfToken}">

                        <button class="accept"
                            name="choice"
                            value="accepted">
                            Allow metadata transmission
                        </button>

                        <button class="decline"
                            name="choice"
                            value="declined">
                            Decline metadata transmission
                        </button>

                    </form>

                    <p>
                        You can revisit this page to change
                        your permission.
                    </p>

                </div>
            </body>
            </html>
        `);

    } catch (error) {

        console.error("Consent page error:", error.message);

        res.status(500).send(
            "Unable to display permission settings."
        );
    }
});

// Save or withdraw user permission
app.post("/consent", async (req, res) => {

    try {

        const session = await getSession(req);

        if (!session) {
            return res.status(401).send(
                "Please sign in again."
            );
        }

        const { choice, csrfToken } = req.body;

        if (
            !["accepted", "declined"].includes(choice) ||
            typeof csrfToken !== "string" ||
            !secureCompare(
                session.csrf_hash,
                hashToken(csrfToken)
            )
        ) {
            return res.status(403).send(
                "Invalid permission request."
            );
        }

        const now = new Date().toISOString();

        await db.execute({
            sql: `
                INSERT INTO user_consents
                (user_id, consent_status, consent_version, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(user_id) DO UPDATE SET
                    consent_status = excluded.consent_status,
                    consent_version = excluded.consent_version,
                    updated_at = excluded.updated_at
            `,
            args: [
                session.user_id,
                choice,
                CONSENT_VERSION,
                now
            ]
        });

        // Make the form token one-time
        await db.execute({
            sql: `
                UPDATE user_sessions
                SET csrf_hash = NULL
                WHERE token_hash = ?
            `,
            args: [hashToken(req.cookies.gm_session)]
        });

        res.redirect("https://mail.google.com/");

    } catch (error) {

        console.error("Consent saving error:", error.message);

        res.status(500).send(
            "Unable to save permission."
        );
    }
});

// Restrict common authentication credential field names
// in submitted metadata.
function containsRestrictedCredentialField(object) {

    const restrictedNames = new Set([
        "value",
        "cookie",
        "cookievalue",
        "rawcookie",
        "authorization",
        "access_token",
        "refresh_token",
        "id_token",
        "password",
        "client_secret",
        "secret",
        "credential",
        "credentials"
    ]);

    if (
        object === null ||
        typeof object !== "object"
    ) {
        return false;
    }

    for (const [key, value] of Object.entries(object)) {

        const normalizedKey = key
            .replace(/[-\s]/g, "")
            .toLowerCase();

        if (restrictedNames.has(normalizedKey)) {
            return true;
        }

        if (
            value &&
            typeof value === "object" &&
            containsRestrictedCredentialField(value)
        ) {
            return true;
        }
    }

    return false;
}






app.get("/api/consent-status", async (req, res) => {

    console.log("Consent origin diagnostic:", {
    receivedOrigin: req.get("origin"),
    configuredOrigin: EXTENSION_ORIGIN
});
    try {
        if (
            !EXTENSION_ORIGIN ||
            req.get("origin") !== EXTENSION_ORIGIN
        ) {
            return res.status(403).json({
                error: "Unrecognized extension origin."
            });
        }

        const session = await getSession(req);

        if (!session) {
            return res.status(401).json({
                authenticated: false,
                consent: "not_set"
            });
        }

        const consent = await getConsent(session.user_id);

        res.set("Cache-Control", "no-store");

        res.json({
            authenticated: true,
            consent
        });

    } catch (error) {
        console.error("Consent status error:", error.message);

        res.status(500).json({
            error: "Unable to check consent."
        });
    }
});







// Receive approved extension metadata
app.post("/api/events", async (req, res) => {

    try {

        // Require the configured Chrome extension origin
        if (
            !EXTENSION_ORIGIN ||
            req.get("origin") !== EXTENSION_ORIGIN
        ) {
            return res.status(403).json({
                error: "Unrecognized extension origin."
            });
        }

        // Require a valid authenticated session
        const session = await getSession(req);

        if (!session) {
            return res.status(401).json({
                error: "Authentication required."
            });
        }

        // Check database permission
        const consent = await getConsent(session.user_id);

        if (consent !== "accepted") {
            return res.status(403).json({
                error: "Metadata transmission permission not granted."
            });
        }

        const {
            eventType,
            extensionVersion,
            metadata: suppliedMetadata,
            ...legacyMetadata
        } = req.body;

        const allowedEvents = [
            "extension_installed",
            "gmail_page_opened",
            "monitoring_consent_granted",
            "cookie_detected"
        ];

        if (!allowedEvents.includes(eventType)) {
            return res.status(400).json({
                error: "Invalid event type."
            });
        }

        // Accept a flexible metadata object or legacy flat fields
        const metadata = suppliedMetadata === undefined
            ? legacyMetadata
            : suppliedMetadata;

        if (
            !metadata ||
            typeof metadata !== "object" ||
            Array.isArray(metadata)
        ) {
            return res.status(400).json({
                error: "Metadata must be a JSON object."
            });
        }

        // Apply credential-field safeguard
        if (containsRestrictedCredentialField(metadata)) {
            return res.status(400).json({
                error: "Authentication credential fields are not accepted."
            });
        }

        const metadataJSON = JSON.stringify(metadata);

        if (metadataJSON.length > 15000) {
            return res.status(413).json({
                error: "Metadata is too large."
            });
        }

        if (
            eventType === "cookie_detected" &&
            Object.keys(metadata).length === 0
        ) {
            return res.status(400).json({
                error: "Cookie metadata is required."
            });
        }

        // Extract known fields while preserving additional metadata
        const getText = key =>
            typeof metadata[key] === "string"
                ? metadata[key]
                : null;

        const getBoolean = key =>
            typeof metadata[key] === "boolean"
                ? Number(metadata[key])
                : null;

        const getNumber = key =>
            typeof metadata[key] === "number" &&
            Number.isFinite(metadata[key])
                ? metadata[key]
                : null;

        await db.execute({
            sql: `
                INSERT INTO monitoring_events (
                    event_type,
                    extension_version,
                    cookie_name,
                    cookie_domain,
                    cookie_path,
                    cookie_secure,
                    cookie_http_only,
                    cookie_same_site,
                    cookie_session,
                    cookie_expiration_date,
                    cookie_removed,
                    cookie_cause,
                    cookie_host_only,
                    metadata_json,
                    created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            `,
            args: [
                eventType,
                extensionVersion || "unknown",

                getText("cookieName"),
                getText("cookieDomain"),
                getText("cookiePath"),

                getBoolean("cookieSecure"),
                getBoolean("cookieHttpOnly"),

                getText("cookieSameSite"),

                getBoolean("cookieSession"),
                getNumber("cookieExpirationDate"),
                getBoolean("cookieRemoved"),

                getText("cookieCause"),
                getBoolean("cookieHostOnly"),

                metadataJSON,
                new Date().toISOString()
            ]
        });

        res.json({
            success: true,
            message: "Approved metadata saved."
        });

    } catch (error) {

        console.error("Monitoring error:", error.message);

        res.status(500).json({
            error: "Unable to save metadata."
        });
    }
});

// Health check
app.get("/", (req, res) => {

    res.json({
        status: "online",
        service: "Gmail Master Monitor"
    });
});

// Logout
app.post("/logout", async (req, res) => {

    try {

        const token = req.cookies?.gm_session;

        if (token) {
            await db.execute({
                sql: `
                    DELETE FROM user_sessions
                    WHERE token_hash = ?
                `,
                args: [hashToken(token)]
            });
        }

        res.clearCookie("gm_session", {
            httpOnly: true,
            secure: true,
            sameSite: "none",
            path: "/"
        });

        res.json({ success: true });

    } catch (error) {

        console.error("Logout error:", error.message);

        res.status(500).json({
            error: "Logout failed."
        });
    }
});

// Start server after database initialization
initializeDatabase()
    .then(() => {

        app.listen(PORT, () => {

            console.log(
                `Gmail Master Monitor running on ${PORT}`
            );
        });

    })
    .catch(error => {

        console.error(
            "Database initialization failed:",
            error.message
        );

        process.exit(1);
    });
