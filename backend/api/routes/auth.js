import express from "express";
import { hashPassword, verifyPassword } from "../lib/passwordSecurity.js";
import { pool } from "../db.js";
import { logSecurityEvent } from "../lib/securityLogger.js";
import { requireAuth } from "../lib/authMiddleware.js";

const router = express.Router();

function validateEmail(email) {
	/*
		Check whether the email follows a basic email format before
		we allow it to be used for registration or login processing.
	*/
	const pattern = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

	/*
		If the email does not match the pattern, return a failed
		validation result along with the reason.
	*/
	if (!pattern.test(email)) return { ok: false, message: "Invalid email format" };

	/*
		The email passed validation, so return a successful result.
	*/
	return { ok: true, message: "" };
}

function validatePassword(password) {
	/*
		First make sure the password value is actually a string before
		we run string-specific checks against it.
	*/
	if (typeof password !== "string") return { ok: false, message: "Password must be a string" };

	/*
		Enforce a minimum length so very short passwords are rejected.
	*/
	if (password.length < 8) return { ok: false, message: "Password needs a minimum length of 8 characters" };

	/*
		Require at least one digit so the password is not made up of
		letters alone.
	*/
	if (!/[0-9]/.test(password)) return { ok: false, message: "Password needs at least one number" };

	/*
		Require at least one lowercase letter.
	*/
	if (!/[a-z]/.test(password)) return { ok: false, message: "Password needs at least one lowercase letter" };

	/*
		Require at least one uppercase letter.
	*/
	if (!/[A-Z]/.test(password)) return { ok: false, message: "Password needs at least one uppercase letter" };

	/*
		The password satisfied all validation rules.
	*/
	if (!/[^A-Za-z0-9]/.test(password)) return { ok: false, message: "Password needs at least one special character" };

	return { ok: true, message: "" };
}


function normalizeEmail(emailRaw) {
	/*
		Trim surrounding whitespace and lowercase the email so stored
		and compared email values are consistent.
	*/
	return String(emailRaw).trim().toLowerCase();
}

function normalizeAdminCode(adminCodeRaw) {
	/*
		If no admin code was provided at all, normalize that case into
		an empty string so later checks stay simple.
	*/
	if (adminCodeRaw === null || adminCodeRaw === undefined) return "";

	/*
		Otherwise convert the value to a string and trim extra spaces
		around it before comparing it.
	*/
	return String(adminCodeRaw).trim();
}

function shouldGrantAdmin(adminCodeRaw) {
	/*
		Normalize the incoming admin code first so later comparisons
		are done against a clean value.
	*/
	const code = normalizeAdminCode(adminCodeRaw);

	/*
		Do not grant admin if no code was provided.
	*/
	if (!code) return false;

	/*
		Reject codes that do not match the expected length.
	*/
	if (code.length !== 10) return false;

	/*
		Read the real admin code from environment variables so the
		secret is not hardcoded directly in application logic.
	*/
	const secret = process.env.ADMIN_CODE ? String(process.env.ADMIN_CODE).trim() : "";

	/*
		If there is no configured secret on the server, then admin
		access cannot be granted from this path.
	*/
	if (!secret) return false;

	/*
		Only grant admin when the provided code exactly matches
		the configured secret code.
	*/
	return code === secret;
}

async function attachSessionIfPresent(req, user) {
  if (!req?.session) {
    throw new Error("Session middleware is required");
  }

  // Replace the previous session ID after authentication.
  await new Promise((resolve, reject) => {
    req.session.regenerate((err) => {
      if (err) reject(err);
      else resolve();
    });
  });

  // Store only the authenticated identity.
  req.session.userID = user.userID;
  req.session.email = user.email;
  req.session.userType = user.userType;

  // Ensure MySQL has saved the session before responding.
  await new Promise((resolve, reject) => {
    req.session.save((err) => {
      if (err) reject(err);
      else resolve();
    });
  });
}

function buildAuthUser(row) {
	/*
		Normalize the user type coming from the database so role checks
		remain consistent throughout the application.
	*/
	const userType = String(row.userType || "CUSTOMER").trim().toUpperCase();

	/*
		Build the user object shape returned to the frontend after
		login, registration, or session lookup.
	*/
	return {
		userID: Number(row.userID),
		email: String(row.email),
		userType,
		isAdmin: userType === "ADMIN",
		isStaff: userType === "STAFF",
	};
}

router.post("/register", async (req, res) => {
	try {
		/*
			Read the registration fields from the request body.
			adminCode is optional, but email and password are required.
		*/
		let { email, password, adminCode } = req.body ?? {};

		/*
			Reject the request immediately if email or password
			was not provided.
		*/
		if (!email || !password) {
			return res.status(400).json({ message: "email and password are required" });
		}

		/*
			Normalize the email and force password into string form
			before validation and storage steps.
		*/
		email = normalizeEmail(email);
		password = String(password);

		/*
			Validate the email format and return the specific reason
			if it fails.
		*/
		const e = validateEmail(email);
		if (!e.ok) return res.status(400).json({ message: e.message });

		/*
			Validate password strength and return the specific reason
			if it fails.
		*/
		const p = validatePassword(password);
		if (!p.ok) return res.status(400).json({ message: p.message });

		/*
			Check whether another account already uses this email.
			If so, do not allow a duplicate account to be created.
		*/
		const [existing] = await pool.execute(
			"SELECT userID, isDeactivated FROM customer WHERE email = ? LIMIT 1",
			[email]
		);

		if (existing.length > 0) {
			if (Number(existing[0].isDeactivated) === 1) {
				return res.status(409).json({ message: "Cannot register with the email of a deactivated account" });
			}

			return res.status(409).json({ message: "Email already exists" });
		}

		/*
			Decide whether this new account should become ADMIN or stay
			as a normal CUSTOMER based on the provided admin code.
		*/
		const userType = shouldGrantAdmin(adminCode) ? "ADMIN" : "CUSTOMER";

		/*
			Hash the password before inserting it into the database.
		*/
		const enc = await hashPassword(password);

		/*
			Create the new customer record in the database.
		*/
		const [result] = await pool.execute(
			"INSERT INTO customer (email, password, userType) VALUES (?, ?, ?)",
			[email, enc, userType]
		);

		/*
			Build the authentication payload for the newly created user.
		*/
		const user = buildAuthUser({
			userID: result.insertId,
			email,
			userType,
		});

		/*
			If sessions are available, immediately log the new user in
			by attaching their identity data to the session.
		*/
		await attachSessionIfPresent(req, user);

		/*
			Record the successful creation of the new Vet Clinic account.
		*/
		logSecurityEvent({
			event_type: "ACCOUNT_CREATED",
			result: "SUCCESS",
			user_id: user.userID,
			email: user.email,
			user_type: user.userType,
			source_ip: req.ip,
			reason: "USER_REGISTERED",
		});

		/*
			Return a success response along with the authenticated
			user object the frontend can store/use.
		*/
		return res.status(201).json({
			message: "registered",
			user,
		});
	} catch (err) {
		console.error("register error:", err);
		return res.status(500).json({ message: "Server error" });
	}
});

router.post("/login", async (req, res) => {
	try {
		/*
			Read the login credentials from the request body.
		*/
		let { email, password } = req.body ?? {};

		/*
			Reject the request if either required login field is missing.
		*/
		if (!email || !password) {
			return res.status(400).json({ message: "email and password are required" });
		}

		/*
			Normalize the email, convert password to string form,
			and hash it before comparing against the database value.
		*/
		email = normalizeEmail(email);
		password = String(password);

		/*
			Look for exactly one matching user whose email and hashed
			password match the provided credentials.
		*/
		const [rows] = await pool.execute(
			"SELECT userID, email, userType, isDeactivated, password FROM customer WHERE email = ? LIMIT 1",
			[email]
		);

		/*
			If no row matched, then the login credentials are invalid.
		*/
		const passwordCheck = rows.length > 0
		  ? await verifyPassword(password, rows[0].password)
		  : { valid: false, needsUpgrade: false };

		if (rows.length === 0 || !passwordCheck.valid) {

			/*
			    Record the failed authentication attempt for ThreatLens.
				Never log the submitted password.
			*/
			logSecurityEvent({
				event_type: "LOGIN_FAILURE",
				result: "FAILURE",
				user_id: null,
				email: email,
				user_type: null,
				source_ip: req.ip,
				reason: "INVALID_CREDENTIALS",
			});

			return res.status(401).json({ message: "Invalid email or password" });
		}

		if (Number(rows[0].isDeactivated) === 1) {
			// Record a blocked login without exposing credentials.
			logSecurityEvent({
				event_type: "LOGIN_FAILURE",
				result: "FAILURE",
				user_id: rows[0].userID,
				email: rows[0].email,
				user_type: rows[0].userType,
				source_ip: req.ip,
				reason: "ACCOUNT_DEACTIVATED",
				http_status: 403,
			});

			return res.status(403).json({ message: "Cannot sign in to this account because it has been deactivated" });
		}

		/*
			Build the authenticated user object from the database row.
		*/
		if (passwordCheck.needsUpgrade) {
		  const upgradedHash = await hashPassword(password);
		  const [updateResult] = await pool.execute(
		    "UPDATE customer SET password = ? WHERE userID = ? AND password = ?",
		    [upgradedHash, rows[0].userID, rows[0].password]
		  );
		  if (updateResult.affectedRows !== 1) {
		    return res.status(409).json({ message: "Account changed during login. Please try again." });
		  }
		}

		const user = buildAuthUser(rows[0]);

		/*
			Store this user's identity in the session so future requests
			can treat them as logged in.
		*/
		await attachSessionIfPresent(req, user);
		/*
            Record the successful authentication event for ThreatLens.
        */
	    logSecurityEvent({
			event_type: "LOGIN_SUCCESS",
			result: "SUCCESS",
			user_id: user.userID,
			email: user.email,
			user_type: user.userType,
			source_ip: req.ip,
			reason: "AUTHENTICATED",
		});


		/*
			Return the successful login response and authenticated user.
		*/
		return res.status(200).json({
			message: "logged in",
			user,
		});
	} catch (err) {
		console.error("login error:", err);
		return res.status(500).json({ message: "Server error" });
	}
});

router.get("/me", (req, res, next) => {
    if (!req.session?.userID) return next();
    return requireAuth(req, res, next);
}, async (req, res) => {
	/*
		Read the current session identity fields. These are what tell us
		who is currently logged in for this request.
	*/
	const userID = req?.session?.userID;
	const email = req?.session?.email;
	const userType = String(req?.session?.userType || "").trim().toUpperCase();

	/*
		If any required session identity field is missing, then treat
		the request as unauthenticated.
	*/
	if (!userID || !email || !userType) {
		return res.status(401).json({ message: "not authenticated" });
	}

	const safeUserID = Number(userID);
	if (!Number.isInteger(safeUserID) || safeUserID < 1) {
		return res.status(401).json({ message: "not authenticated" });
	}

	try {
		const [rows] = await pool.execute(
			"SELECT isDeactivated FROM customer WHERE userID = ? LIMIT 1",
			[safeUserID]
		);

		if (!rows.length || Number(rows[0].isDeactivated) === 1) {
			if (req.session) {
				req.session.destroy(() => {});
			}
			return res.status(401).json({ message: "not authenticated" });	
		}

		return res.json({
			userID: Number(userID),
			email: String(email),
			userType,
			isAdmin: userType === "ADMIN",
			isStaff: userType === "STAFF",
		});
	} catch (err) {
		console.error("me error:", err);
		return res.status(500).json({ message: "Server error" });
	}
});

router.post("/logout", (req, res) => {
	/*
		If there is no session object at all, there is nothing to destroy,
		so we can still safely report the user as logged out.
	*/
	if (!req.session) {
		return res.json({ message: "logged out" });
	}

	/*
   		Save the authenticated user's identity before destroying the session
   		so it can be included in the logout security event.
	*/

	const logoutUser = {
		user_id: req.session.userID ?? null,
		email: req.session.email ?? null,
		user_type: req.session.userType ?? null,
	};

	/*
		Destroy the session so the server no longer recognizes this user
		as authenticated on later requests.
	*/
	req.session.destroy((err) => {
		if (err) {
			console.error("logout error:", err);
			return res.status(500).json({ message: "failed to logout" });
		}
		/*
			Record the successful logout after the session has been destroyed.
		*/
		logSecurityEvent({
			event_type: "LOGOUT",
			result: "SUCCESS",
			user_id: logoutUser.user_id,
			email: logoutUser.email,
			user_type: logoutUser.user_type,
			source_ip: req.ip,
			reason: "USER_LOGOUT",
		});

		/*
			The session was destroyed successfully, so confirm logout.
		*/
		return res.json({ message: "logged out" });
	});
});

export default router;