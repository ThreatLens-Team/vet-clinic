import express from "express";
import cors from "cors";
import { loginLimiter, registerLimiter } from "./lib/authRateLimit.js";
import { deleteExpiredRateLimitCounters } from "./lib/mysqlRateLimitStore.js";
import dotenv from "dotenv";
import session from "express-session";
import MySQLStoreFactory from "express-mysql-session";
import { pool } from "./db.js";

import inventoryRoutes from "./routes/inventory.js";
import roomsRoutes from "./routes/rooms.js";
import staffRoutes from "./routes/staff.js";
import staffAppointmentsRoutes from "./routes/staffAppointments.js";
import staffAvailabilityRoutes from "./routes/staffAvailability.js";
import resourcesRoutes from "./routes/resources.js";
import authRoutes from "./routes/auth.js";
import medicineRoutes from "./routes/medicine.js";
import equipmentRoutes from "./routes/equipment.js";

import appointmentsRoutes from "./routes/appointments.js";
import reservationsRoutes from "./routes/reservations.js";
import usersRoutes from "./routes/users.js";
import appointmentIssuesRoutes from "./routes/appointmentIssues.js";
import appointmentSummaryRoutes from "./routes/appointmentSummary.js";
import reviewsRoutes from "./routes/reviews.js";

import adminAnalyticsRoutes from "./routes/adminAnalytics.js";

import path from "path";
import profileRoutes from "./routes/profile.js";
import { startNotificationScheduler } from "./lib/notifications.js";

dotenv.config();

const app = express();

app.set("trust proxy", "loopback");

app.use(cors({
	origin: process.env.FRONTEND_ORIGIN || "http://localhost:5173",
	credentials: true,
}));

app.use(express.json());
app.use(express.urlencoded({ extended: true }));

const MySQLStore = MySQLStoreFactory(session);

const sessionStore = new MySQLStore({
  createDatabaseTable: false,
  clearExpired: true,
  checkExpirationInterval: 15 * 60 * 1000,
  endConnectionOnClose: false,
  expiration: 7 * 24 * 60 * 60 * 1000,
}, pool);

if (!process.env.SESSION_SECRET ||
    process.env.SESSION_SECRET.length < 32) {
  throw new Error("A strong SESSION_SECRET is required");
}

if (process.env.NODE_ENV === "production" &&
    process.env.SESSION_COOKIE_SECURE === "false") {
  throw new Error("Production requires secure session cookies");
}

app.use(session({
  name: "vet.sid",
  store: sessionStore,
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: "lax",
    secure: process.env.SESSION_COOKIE_SECURE !== "false",
    maxAge: 1000 * 60 * 60 * 24 * 7,
  },
}));

app.get("/api/db-test", async (_req, res) => {
	try {
		const conn = await pool.getConnection();
		conn.release();
		res.json({ connected: true });
	} catch (e) {
		res.status(500).json({ connected: false, error: e.message });
	}
});

app.use("/api/inventory", inventoryRoutes);
app.use("/api/rooms", roomsRoutes);
app.use("/api/staff", staffAvailabilityRoutes);
app.use("/api/staff", staffRoutes);
app.use("/api/staff", staffAppointmentsRoutes);
app.use("/api/resources", resourcesRoutes);
app.post("/api/auth/login", loginLimiter);
app.post("/api/auth/register", registerLimiter);
app.use("/api/auth", authRoutes);

// Periodically remove expired authentication rate-limit counters.
let rateLimitCleanupRunning = false;

const rateLimitCleanupTimer = setInterval(async () => {
    if (rateLimitCleanupRunning) return;
    rateLimitCleanupRunning = true;

    try {
        const removed = await deleteExpiredRateLimitCounters();
        if (removed > 0) {
            console.log(`Expired rate-limit counters removed: ${removed}`);
        }
    } catch (error) {
        console.error("Rate-limit cleanup failed", error);
    } finally {
        rateLimitCleanupRunning = false;
    }
}, 5 * 60 * 1000);

rateLimitCleanupTimer.unref();
app.use("/api/medicine", medicineRoutes);
app.use("/api/equipment", equipmentRoutes);

app.use("/api/appointments", appointmentsRoutes);
app.use("/api/reservations", reservationsRoutes);
app.use("/api/users", usersRoutes);
app.use("/api/appointment-issues", appointmentIssuesRoutes);
app.use("/api/appointment-summaries", appointmentSummaryRoutes);
app.use("/api/reviews", reviewsRoutes);

app.use("/uploads", express.static(path.resolve(process.cwd(), "uploads")));
app.use("/api/profile", profileRoutes);

app.use("/api/admin/analytics", adminAnalyticsRoutes);

// scheduler starts once when the api boots
startNotificationScheduler();

const port = process.env.PORT || 3001;
app.listen(port, "127.0.0.1", () => {
	console.log("API running on port", port);
});