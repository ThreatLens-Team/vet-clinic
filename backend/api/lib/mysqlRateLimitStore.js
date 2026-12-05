import crypto from "node:crypto";
import { pool } from "../db.js";

export class MySQLRateLimitStore {
    constructor(scope) {
        if (!["login", "register"].includes(scope)) {
            throw new Error("Invalid rate-limit scope");
        }

        this.scope = scope;
        this.prefix = `auth:${scope}:`;
        this.windowMs = 0;
    }

    init(options) {
        this.windowMs = options.windowMs;
    }

    hashKey(key) {
        const secret =
            process.env.RATE_LIMIT_KEY_SECRET ||
            process.env.SESSION_SECRET;

        if (!secret || secret.length < 32) {
            throw new Error("Rate-limit hashing secret unavailable");
        }

        return crypto
            .createHmac("sha256", secret)
            .update(this.scope)
            .update("\\0")
            .update(key)
            .digest();
    }

    async increment(key) {
        const keyHash = this.hashKey(key);
        const now = Date.now();
        const newReset = now + this.windowMs;
        const conn = await pool.getConnection();

        try {
            await conn.beginTransaction();

            await conn.execute(
                `INSERT INTO auth_rate_limit_counters
                 (limiter_scope, key_hash, hit_count, reset_epoch_ms)
                 VALUES (?, ?, 1, ?)
                 ON DUPLICATE KEY UPDATE
                 hit_count = IF(
                     reset_epoch_ms <= ?,
                     1,
                     hit_count + 1
                 ),
                 reset_epoch_ms = IF(
                     reset_epoch_ms <= ?,
                     ?,
                     reset_epoch_ms
                 )`,
                [
                    this.scope, keyHash, newReset,
                    now, now, newReset
                ]
            );

            const [rows] = await conn.execute(
                `SELECT hit_count, reset_epoch_ms
                 FROM auth_rate_limit_counters
                 WHERE limiter_scope = ?
                   AND key_hash = ?`,
                [this.scope, keyHash]
            );

            if (rows.length !== 1) {
                throw new Error("Rate-limit counter unavailable");
            }

            await conn.commit();

            return {
                totalHits: Number(rows[0].hit_count),
                resetTime: new Date(
                    Number(rows[0].reset_epoch_ms)
                ),
            };
        } catch (error) {
            try {
                await conn.rollback();
            } catch (rollbackError) {
                console.error(
                    "Rate-limit transaction rollback failed",
                    rollbackError
                );
            }
            throw error;
        } finally {
            conn.release();
        }
    }

    async decrement(key) {
        const keyHash = this.hashKey(key);

        await pool.execute(
            `UPDATE auth_rate_limit_counters
             SET hit_count = hit_count - 1
             WHERE limiter_scope = ?
               AND key_hash = ?
               AND hit_count > 0
               AND reset_epoch_ms > ?`,
            [this.scope, keyHash, Date.now()]
        );
    }

    async resetKey(key) {
        const keyHash = this.hashKey(key);

        await pool.execute(
            `DELETE FROM auth_rate_limit_counters
             WHERE limiter_scope = ?
               AND key_hash = ?`,
            [this.scope, keyHash]
        );
    }
}

// Delete expired counters in bounded batches to prevent table growth.
export async function deleteExpiredRateLimitCounters() {
    const [result] = await pool.execute(
        `DELETE FROM auth_rate_limit_counters
         WHERE reset_epoch_ms <= ?
         ORDER BY reset_epoch_ms
         LIMIT 1000`,
        [Date.now()]
    );

    return Number(result.affectedRows ?? 0);
}
