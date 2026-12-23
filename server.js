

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


// Temporary storage for Google OAuth security states
const oauthStates = new Map();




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
            created_at TEXT NOT NULL,
            last_login_at TEXT NOT NULL
        )
    `);

    // Store individual login records
    await db.execute(`
        CREATE TABLE IF NOT EXISTS login_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES app_users(id)
        )
    `);






    await db.execute(`
        CREATE TABLE IF NOT EXISTS monitoring_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_type TEXT NOT NULL,
            extension_version TEXT,
            cookie_name TEXT,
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
        ["cookie_domain", "TEXT"],
        ["cookie_secure", "INTEGER"],
        ["cookie_http_only", "INTEGER"],
        ["cookie_same_site", "TEXT"]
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




// Start Google sign-in
app.get("/auth/google", (req, res) => {
    try {
        // Generate a unique security state
        const state = randomBytes(32).toString("hex");

        // Remember the state for 10 minutes
        oauthStates.set(state, Date.now());

        // Remove expired states
        for (const [key, createdAt] of oauthStates.entries()) {
            if (Date.now() - createdAt > 10 * 60 * 1000) {
                oauthStates.delete(key);
            }
        }

        // Bind the state to this browser
        res.cookie("oauth_state", state, {
            httpOnly: true,
            secure: true,
            sameSite: "lax",
            maxAge: 10 * 60 * 1000,
            path: "/"
        });

        // Generate Google's authorization URL
        const authorizationUrl = oauth2Client.generateAuthUrl({
            access_type: "online",
            scope: [
                "openid",
                "email",
                "profile"
            ],
            state: state,
            prompt: "select_account"
        });

        res.redirect(authorizationUrl);

    } catch (error) {
        console.error("Google sign-in error:", error.message);
        res.status(500).send("Unable to start Google sign-in.");
    }
});







// Google OAuth callback
app.get("/auth/google/callback", async (req, res) => {
    try {
        const { code, state, error } = req.query;

        // Clear the temporary security cookie when finished
        const clearOAuthCookie = () => {
            res.clearCookie("oauth_state", {
                httpOnly: true,
                secure: true,
                sameSite: "lax",
                path: "/"
            });
        };

        // Check whether Google returned an authentication error
        if (error) {
            clearOAuthCookie();
            return res.status(400).send("Google sign-in was not completed.");
        }

        // Check the authorization code and returned state
        if (
            typeof code !== "string" ||
            typeof state !== "string"
        ) {
            clearOAuthCookie();
            return res.status(400).send("Invalid Google sign-in response.");
        }

        // Read the original state from the browser cookie
        const browserState = req.cookies?.oauth_state;

        // Check that the state belongs to a recent login request
        const createdAt = oauthStates.get(state);

        if (
            !browserState ||
            browserState !== state ||
            !createdAt ||
            Date.now() - createdAt > 10 * 60 * 1000
        ) {
            oauthStates.delete(state);
            clearOAuthCookie();
            return res.status(403).send("Google sign-in security check failed.");
        }

        // Make the state unusable after successful verification
        oauthStates.delete(state);
        clearOAuthCookie();

        // Exchange Google's authorization code for tokens
        const userClient = new google.auth.OAuth2(
            process.env.GOOGLE_CLIENT_ID,
            process.env.GOOGLE_CLIENT_SECRET,
            process.env.GOOGLE_REDIRECT_URI
        );

        const { tokens } = await userClient.getToken(code);

        if (!tokens.id_token) {
            return res.status(401).send("Google did not provide an identity token.");
        }

        // Verify Google's identity token
        const ticket = await userClient.verifyIdToken({
            idToken: tokens.id_token,
            audience: process.env.GOOGLE_CLIENT_ID
        });

        const user = ticket.getPayload();

        if (!user || !user.sub || !user.email || user.email_verified !== true) {
            return res.status(401).send("Unable to verify Google account.");
        }

        // Record the verified user in Turso
        const now = new Date().toISOString();

        await db.execute({
            sql: `INSERT INTO app_users
                (google_id, email, name, created_at, last_login_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(google_id) DO UPDATE SET
                    email = excluded.email,
                    name = excluded.name,
                    last_login_at = excluded.last_login_at`,
            args: [
                user.sub,
                user.email,
                user.name || null,
                now,
                now
            ]
        });

        // Find the registered user's database ID
        const result = await db.execute({
            sql: "SELECT id FROM app_users WHERE google_id = ?",
            args: [user.sub]
        });

        const userId = result.rows[0]?.id;

        if (!userId) {
            throw new Error("Unable to retrieve registered user.");
        }

        // Record this successful login
        await db.execute({
            sql: `INSERT INTO login_events (user_id, created_at)
                  VALUES (?, ?)`,
            args: [userId, now]
        });

        res.redirect(
    `https://mail.google.com/mail/u/${encodeURIComponent(user.email)}/`
);
    } catch (error) {
        console.error("Google OAuth callback error:", error.message);
        res.status(500).send("Google sign-in could not be completed.");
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

        // Reject actual cookie values
        if (
            Object.prototype.hasOwnProperty.call(req.body, "cookieValue") ||
            Object.prototype.hasOwnProperty.call(req.body, "value") ||
            Object.prototype.hasOwnProperty.call(req.body, "cookie")
        ) {
            return res.status(400).json({
                error: "Raw cookie values are not accepted"
            });
        }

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