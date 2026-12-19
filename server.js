

import express from "express";
import { createClient } from "@libsql/client";

const app = express();
app.use(express.json({ limit: "10kb" }));

const db = createClient({
    url: process.env.TURSO_DATABASE_URL,
    authToken: process.env.TURSO_AUTH_TOKEN
});

// Create monitoring table
async function initializeDatabase() {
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
