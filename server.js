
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
            created_at TEXT NOT NULL
        )
    `);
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
        const { eventType, extensionVersion } = req.body;

        const allowedEvents = [
            "extension_installed",
            "gmail_page_opened",
            "monitoring_consent_granted"
        ];

        if (!allowedEvents.includes(eventType)) {
            return res.status(400).json({
                error: "Invalid event type"
            });
        }

        await db.execute({
            sql: `INSERT INTO monitoring_events
                  (event_type, extension_version, created_at)
                  VALUES (?, ?, ?)`,
            args: [
                eventType,
                extensionVersion || "unknown",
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
            console.log(`Gmail Master Monitor running on ${PORT}`);
        });
    })
    .catch(error => {
        console.error("Database initialization failed:", error.message);
        process.exit(1);
    });
