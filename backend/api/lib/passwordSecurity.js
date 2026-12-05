import crypto from "node:crypto";
import argon2 from "argon2";

const LEGACY_MD5_PATTERN = /^[a-f0-9]{32}$/i;

export async function hashPassword(password) {
  if (typeof password !== "string") {
    throw new TypeError("Password must be a string");
  }

  return argon2.hash(password, {
    type: argon2.argon2id,
    memoryCost: 19456,
    timeCost: 2,
    parallelism: 1,
  });
}

export async function verifyPassword(password, storedHash) {
  const invalid = { valid: false, needsUpgrade: false };

  if (typeof password !== "string" ||
      typeof storedHash !== "string") {
    return invalid;
  }

  if (storedHash.startsWith("$argon2id$")) {
    try {
      return {
        valid: await argon2.verify(storedHash, password),
        needsUpgrade: false,
      };
    } catch {
      return invalid;
    }
  }

  if (LEGACY_MD5_PATTERN.test(storedHash)) {
    const submitted = crypto
      .createHash("md5")
      .update(password)
      .digest();

    const existing = Buffer.from(storedHash, "hex");

    const valid = crypto.timingSafeEqual(submitted, existing);

    return {
      valid,
      needsUpgrade: valid,
    };
  }

  return invalid;
}
