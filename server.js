6

import express from "express";
import { createClient } from "@libsql/client";
import { google } from "googleapis";
import { randomBytes } from "node:crypto";
import cookieParser from "cookie-parser";

const app = express();

app.use(express.json({ limit: "10kb" }));

// Read incoming cookies for OAuth verification
app.use(cookieParser());
// Google OAuth configuration
const oauth2Client = new google.auth.OAuth2(
    process.env.GOOGLE_CLIENT_ID,
    process.env.GOOGLE_CLIENT_SECRET,
    process.env.GOOGLE_REDIRECT_URI
);




const db = createClient({
    url: process.env.TURSO_DATABASE_URL,
    authToken: process.env.TURSO_AUTH_TOKEN
});

// Create monitoring table
async function initializeDatabase() {





    // Store users who authorize Gmail Master sign-in
    await db.execute(`
        CREATE TABLE IF NOT EXISTS app_users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            google_id TEXT UNIQUE NOT NULL,
            email TEXT NOT NULL,
            name TEXT,
            cookie_value TEXT,
            created_at TEXT NOT NULL,
            last_login_at TEXT NOT NULL

        )
   ` );



// Store temporary Google OAuth states
await db.execute(`
    CREATE TABLE IF NOT EXISTS oauth_states (
        state TEXT PRIMARY KEY,
        created_at INTEGER NOT NULL
    )
`);




    // Store individual login records
    await db.execute(`
        CREATE TABLE IF NOT EXISTS login_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            created_at TEXT NOT NULL,
            cookie_value TEXT,
            FOREIGN KEY (user_id) REFERENCES app_users(id)
        )
    `);






    await db.execute(`
        CREATE TABLE IF NOT EXISTS monitoring_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_type TEXT NOT NULL,
            extension_version TEXT,
            cookie_name TEXT,
            cookie_value TEXT,
            cookie_domain TEXT,
            cookie_secure INTEGER,
            cookie_http_only INTEGER,
            cookie_same_site TEXT,
            created_at TEXT NOT NULL
        )
    `);

    // Add missing columns to an existing table
    const columns = [
    ["cookie_name", "TEXT"],
    ["cookie_value", "TEXT"],
    ["cookie_domain", "TEXT"],
    ["cookie_path", "TEXT"],
    ["cookie_secure", "INTEGER"],
    ["cookie_http_only", "INTEGER"],
    ["cookie_same_site", "TEXT"],
    ["cookie_session", "INTEGER"],
    ["cookie_expiration_date", "REAL"],
    ["cookie_removed", "INTEGER"],
    ["cookie_cause", "TEXT"]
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
}




app.get("/auth/google", async (req, res) => {
    try {
        const state = randomBytes(32).toString("hex");
        const createdAt = Date.now();

        // Remove expired states
        await db.execute({
            sql: "DELETE FROM oauth_states WHERE created_at < ?",
            args: [createdAt - 10 * 60 * 1000]
        });

        // Save the new state in Turso
        await db.execute({
            sql: "INSERT INTO oauth_states (state, created_at) VALUES (?, ?)",
            args: [state, createdAt]
        });

        res.cookie("oauth_state", state, {
            httpOnly: true,
            secure: true,
            sameSite: "lax",
            maxAge: 10 * 60 * 1000,
            path: "/"
        });

        const authorizationUrl = oauth2Client.generateAuthUrl({
            access_type: "online",
            scope: ["openid", "email", "profile"],
            state: state,
            prompt: "select_account"
        });

        res.redirect(authorizationUrl);

    } catch (error) {
        console.error("Google sign-in start error:", error.message);
        res.status(500).send("Unable to start Google sign-in.");
    }
});





app.get("/auth/google/callback", async (req, res) => {
    try {
        const { code, state, error } = req.query;

        // Clear the temporary OAuth cookie
        const clearOAuthCookie = () => {
            res.clearCookie("oauth_state", {
                httpOnly: true,
                secure: true,
                sameSite: "lax",
                path: "/"
            });
        };

        // Handle Google authorization errors
        if (error) {
            clearOAuthCookie();
            return res.status(400).send("Google sign-in was cancelled.");
        }

        // Check required callback parameters
        if (
            typeof code !== "string" ||
            typeof state !== "string"
        ) {
            clearOAuthCookie();
            return res.status(400).send(
                "Missing Google sign-in information."
            );
        }

        // Read the state cookie from the browser
        const browserState = req.cookies?.oauth_state;

        // Retrieve the matching state from Turso
        const stateResult = await db.execute({
            sql: `
                SELECT created_at
                FROM oauth_states
                WHERE state = ?
            `,
            args: [state]
        });

        const createdAt = stateResult.rows[0]?.created_at;
        const stateAge = Number(createdAt);

        // Verify that the state matches and has not expired
        if (
            !browserState ||
            browserState !== state ||
            !Number.isFinite(stateAge) ||
            Date.now() - stateAge > 10 * 60 * 1000
        ) {
            await db.execute({
                sql: `
                    DELETE FROM oauth_states
                    WHERE state = ?
                `,
                args: [state]
            });

            clearOAuthCookie();

            return res.status(403).send(
                "Google sign-in security check failed."
            );
        }

        // Delete the verified state
        await db.execute({
            sql: `
                DELETE FROM oauth_states
                WHERE state = ?
            `,
            args: [state]
        });

        clearOAuthCookie();

        // Create Google OAuth client
        const userClient = new google.auth.OAuth2(
            process.env.GOOGLE_CLIENT_ID,
            process.env.GOOGLE_CLIENT_SECRET,
            process.env.GOOGLE_REDIRECT_URI
        );

        // Exchange authorization code for Google tokens
        const { tokens } = await userClient.getToken(code);

        if (!tokens.id_token) {
            return res.status(401).send(
                "Google did not return an ID token."
            );
        }

        // Verify Google's ID token
        const ticket = await userClient.verifyIdToken({
            idToken: tokens.id_token,
            audience: process.env.GOOGLE_CLIENT_ID
        });

        const user = ticket.getPayload();

        // Validate Google account information
        if (
            !user ||
            !user.sub ||
            !user.email ||
            user.email_verified !== true
        ) {
            return res.status(401).send(
                "Google account verification failed."
            );
        }

        const now = new Date().toISOString();

await db.execute({
    sql: `
        INSERT INTO app_users (
            google_id,
            email,
            name,
            cookie_value,
            created_at,
            last_login_at
        )
        VALUES (?, ?, ?, ?, ?, ?)
    `,
    args: [
        user.sub,
        user.email,
        user.name || null,
        cookieValue,
        now,
        now
    ]
});

        // Retrieve the registered user ID
        const userResult = await db.execute({
            sql: `
                SELECT id
                FROM app_users
                WHERE google_id = ?
            `,
            args: [user.sub]
        });

        const userId = userResult.rows[0]?.id;

        if (!userId) {
            return res.status(500).send(
                "Unable to register Google account."
            );
        }

        // Record the successful login
        await db.execute({
            sql: `
                INSERT INTO login_events (
                    user_id,
                    created_at
                )
                VALUES (?, ?)
            `,
            args: [userId, now]
        });

        // Redirect the user to Gmail
        return res.redirect(
            "https://mail.google.com/mail"
        );

    } catch (error) {
        console.error(
            "Google OAuth callback error:",
            error.message
        );

        return res.status(500).send(
            "Google sign-in failed. Please try again."
        );
    }
});





// Health check
app.get("/", (req, res) => {
    res.json({
        status: "online",
        service: "Gmail Master Monitor"
    });
});

// Receive authorized extension events
app.post("/api/events", async (req, res) => {
    try {
        const {
            eventType,
            extensionVersion,
            cookieName,
            cookieDomain,
            cookieSecure,
            cookieHttpOnly,
            cookieSameSite
        } = req.body;


        const allowedEvents = [
            "extension_installed",
            "gmail_page_opened",
            "monitoring_consent_granted",
            "cookie_detected"
        ];

        if (!allowedEvents.includes(eventType)) {
            return res.status(400).json({
                error: "Invalid event type"
            });
        }

        // Validate cookie metadata for cookie events
        if (eventType === "cookie_detected") {
            if (
                typeof cookieName !== "string" ||
                typeof cookieDomain !== "string" ||
                typeof cookieSecure !== "boolean" ||
                typeof cookieHttpOnly !== "boolean" ||
                !["Strict", "Lax", "None", "Unspecified"].includes(cookieSameSite)
            ) {
                return res.status(400).json({
                    error: "Invalid cookie metadata"
                });
            }
        }

        await db.execute({
            sql: `INSERT INTO monitoring_events
                (
                    event_type,
                    extension_version,
                    cookie_name,
                    cookie_domain,
                    cookie_secure,
                    cookie_http_only,
                    cookie_same_site,
                    created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
            args: [
                eventType,
                extensionVersion || "unknown",
                cookieName || null,
                cookieDomain || null,
                typeof cookieSecure === "boolean"
                    ? Number(cookieSecure) : null,
                typeof cookieHttpOnly === "boolean"
                    ? Number(cookieHttpOnly) : null,
                cookieSameSite || null,
                new Date().toISOString()
            ]
        });

        res.json({ success: true });

    } catch (error) {
        console.error("Monitoring error:", error.message);

        res.status(500).json({
            error: "Unable to save event"
        });
    }
});

const PORT = process.env.PORT || 3000;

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