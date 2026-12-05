import { rateLimit } from "express-rate-limit";
import { MySQLRateLimitStore } from "./mysqlRateLimitStore.js";
import { logSecurityEvent } from "./securityLogger.js";

function blockedHandler(reason) {
    return (req, res) => {
        try {
            logSecurityEvent({
                event_type: "RATE_LIMIT_EXCEEDED",
                result: "FAILURE",
                user_id: req.session?.userID ?? null,
                source_ip: req.ip,
                reason,
                http_status: 429,
                http_method: req.method,
                route: req.originalUrl,
            });
        } catch (error) {
            console.error("Rate-limit security logging failed", error);
        }

        return res.status(429).json({
            message: "Too many attempts. Please try again later.",
        });
    };
}

export const loginLimiter = rateLimit({
    store: new MySQLRateLimitStore("login"),
    windowMs: 15 * 60 * 1000,
    limit: 10,
    skipSuccessfulRequests: true,
    standardHeaders: "draft-7",
    legacyHeaders: false,
    handler: blockedHandler("LOGIN_RATE_LIMIT"),
});

export const registerLimiter = rateLimit({
    store: new MySQLRateLimitStore("register"),
    windowMs: 60 * 60 * 1000,
    limit: 5,
    standardHeaders: "draft-7",
    legacyHeaders: false,
    handler: blockedHandler("REGISTRATION_RATE_LIMIT"),
});
