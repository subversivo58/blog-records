
/**
 * @file BlogRecords.mjs
 * @description Cloudflare Worker that handles public feedback, error reports, analytics, signed comments, and authenticated administrative record management.
 * @license The MIT License (MIT) - [https://github.com/subversivo58/blog-records/blob/main/LICENSE]
 * @copyright Copyright (c) 2026 Lauro Moraes - [https://github.com/subversivo58]
 */

import { JWToken } from "./JWToken.mjs";
import CryptoHandler from "./CryptoHandler.mjs";


const ALLOWED_ORIGIN = "https://subversivo58.github.io";

const JWT_AUDIENCE = "blog-records";

const PAGE_SIZE = 25;

const ERROR_TYPES = [
    "custom",
    "css",
    "javascript",
    "language",
    "plugin",
    "server"
];

const ADMIN_TABLES = [
    "feedback",
    "errors",
    "analytics"
];


// ============================================================
// RESPONSE
// ============================================================

/**
 * Create a JSON response with the supplied HTTP status.
 * @param {*} data - Binary data to encode.
 * @param {*} status - The status value used by this operation.
 * @returns {*} The result of the operation.
 */
function jsonResponse(data, status = 200) {
    return Response.json(data, {
        status
    });
}


/**
 * Create a standardized JSON error response.
 * @param {*} error - The error value used by this operation.
 * @param {*} status - The status value used by this operation.
 * @returns {*} The result of the operation.
 */
function errorResponse(error, status) {
    return jsonResponse({
        success: false,
        error
    }, status);
}


/**
 * Apply the configured CORS headers to an existing response.
 * @param {*} response - The response value used by this operation.
 * @returns {*} The result of the operation.
 */
function corsResponse(response) {
    const headers = new Headers(response.headers);

    headers.set("Access-Control-Allow-Origin", ALLOWED_ORIGIN);
    headers.set("Access-Control-Allow-Methods", "GET, POST, PATCH, DELETE, OPTIONS");
    headers.set("Access-Control-Allow-Headers", "Authorization, Content-Type");
    headers.set("Access-Control-Max-Age", "86400");
    headers.set("Vary", "Origin");

    return new Response(response.body, {
        status: response.status,
        statusText: response.statusText,
        headers
    });
}


/**
 * Validate a CORS preflight request and return its response.
 * @param {*} request - The request value used by this operation.
 * @returns {*} The result of the operation.
 */
function handlePreflight(request) {
    const requestedMethod = request.headers.get(
        "Access-Control-Request-Method"
    );

    const requestedHeaders = request.headers.get(
        "Access-Control-Request-Headers"
    );

    const allowedMethods = [
        "GET",
        "POST",
        "PATCH",
        "DELETE"
    ];

    const allowedHeaders = [
        "authorization",
        "content-type"
    ];

    if (
        !requestedMethod ||
        !allowedMethods.includes(requestedMethod.toUpperCase())
    ) {
        return errorResponse("Method Not Allowed", 405);
    }

    if (requestedHeaders) {
        const headers = requestedHeaders
            .split(",")
            .map(header => header.trim().toLowerCase());

        if (
            headers.some(header => !allowedHeaders.includes(header))
        ) {
            return errorResponse("Headers Not Allowed", 403);
        }
    }

    return new Response(null, {
        status: 204
    });
}


// ============================================================
// JWT AUTHENTICATION
// ============================================================

/**
 * Create an HTTP 401 response for an unauthorized request.
 * @param {*} message - Human-readable error message.
 * @returns {*} The result of the operation.
 */
function unauthorized(message = "Unauthorized") {
    return errorResponse(message, 401);
}


/**
 * Normalize a PEM or Base64 public key to Base64URL encoding.
 * @param {*} value - The value to encode or decode.
 * @returns {*} The result of the operation.
 */
function normalizePublicKey(value) {
    return value
        .replace(/-----BEGIN PUBLIC KEY-----/g, "")
        .replace(/-----END PUBLIC KEY-----/g, "")
        .replace(/\s/g, "")
        .replace(/\+/g, "-")
        .replace(/\//g, "_")
        .replace(/=+$/g, "");
}


/**
 * Decode and verify the administrator JWT against its configured public key.
 * @param {*} request - The request value used by this operation.
 * @param {*} env - The env value used by this operation.
 * @returns {Promise<*>} The result of the operation.
 */
async function authenticateAdmin(request, env) {
    const authorization = request.headers.get("Authorization");
    const match = authorization?.match(/^Bearer\s+(\S+)$/i);

    if (!match) {
        return unauthorized("Invalid authorization header");
    }

    const token = match[1];

    const jwt = new JWToken({
        audience: JWT_AUDIENCE
    });

    let decoded;

    try {
        decoded = jwt.decode(token);
    } catch {
        return unauthorized("Invalid token");
    }

    const kid = decoded.header?.kid;

    if (
        typeof kid !== "string" ||
        !/^[a-f0-9]{32}$/i.test(kid)
    ) {
        return unauthorized("Invalid key identifier");
    }

    const storedPublicKey = env[`K_${kid}`];

    if (typeof storedPublicKey !== "string") {
        return unauthorized("Public key not found");
    }

    try {
        const publicKey = await jwt.importKey({
            keyId: kid,
            type: "public",
            keyData: normalizePublicKey(storedPublicKey),
            format: "spki"
        });

        await jwt.verify({
            token,
            publicKey
        });

    } catch {
        return unauthorized("Token verification failed");
    }

    return null;
}


// ============================================================
// DATE VALIDATION
// ============================================================

/**
 * Check whether a value is a real calendar date in YYYY-MM-DD format.
 * @param {*} value - The value to encode or decode.
 * @returns {boolean} The result of the operation.
 */
function isValidDate(value) {
    if (
        typeof value !== "string" ||
        !/^\d{4}-\d{2}-\d{2}$/.test(value)
    ) {
        return false;
    }

    const date = new Date(`${value}T00:00:00.000Z`);

    return (
        !Number.isNaN(date.getTime()) &&
        date.toISOString().slice(0, 10) === value
    );
}


// ============================================================
// PUBLIC HANDLERS
// ============================================================

// ------------------------------------------------------------
// FEEDBACK
// ------------------------------------------------------------

/**
 * Validate and store a public feedback submission.
 * @param {*} request - The request value used by this operation.
 * @param {*} env - The env value used by this operation.
 * @returns {Promise<*>} The result of the operation.
 */
async function handleFeedback(request, env) {
    let data;

    try {
        data = await request.json();
    } catch {
        return errorResponse("Invalid JSON", 400);
    }

    const rating = data?.rating;
    const message = data?.message;

    if (
        !Number.isInteger(rating) ||
        rating < 1 ||
        rating > 5
    ) {
        return errorResponse(
            "Rating must be an integer between 1 and 5",
            400
        );
    }

    if (
        typeof message !== "string" ||
        message.trim().length < 1 ||
        message.trim().length > 500
    ) {
        return errorResponse(
            "Message must contain between 1 and 500 characters",
            400
        );
    }

    try {
        const result = await env.DB.prepare(`
            INSERT INTO feedback (rating, message)
            VALUES (?, ?)
        `)
        .bind(rating, message.trim())
        .run();

        return jsonResponse({
            success: true,
            id: result.meta.last_row_id
        }, 201);

    } catch {
        return errorResponse(
            "Failed to save feedback",
            500
        );
    }
}


// ------------------------------------------------------------
// ERRORS
// ------------------------------------------------------------

/**
 * Validate and store a client error report.
 * @param {*} request - The request value used by this operation.
 * @param {*} env - The env value used by this operation.
 * @returns {Promise<*>} The result of the operation.
 */
async function handleErrors(request, env) {
    let data;

    try {
        data = await request.json();
    } catch {
        return errorResponse("Invalid JSON", 400);
    }

    const type = data?.type;
    const message = data?.message;

    if (!ERROR_TYPES.includes(type)) {
        return errorResponse("Invalid error type", 400);
    }

    if (
        typeof message !== "string" ||
        message.trim().length < 1 ||
        message.trim().length > 280
    ) {
        return errorResponse(
            "Message must contain between 1 and 280 characters",
            400
        );
    }

    try {
        const result = await env.DB.prepare(`
            INSERT INTO errors (type, message)
            VALUES (?, ?)
        `)
        .bind(type, message.trim())
        .run();

        return jsonResponse({
            success: true,
            id: result.meta.last_row_id
        }, 201);

    } catch {
        return errorResponse(
            "Failed to save error report",
            500
        );
    }
}


// ------------------------------------------------------------
// ANALYTICS
// ------------------------------------------------------------

/**
 * Store an analytics payload as JSON.
 * @param {*} request - The request value used by this operation.
 * @param {*} env - The env value used by this operation.
 * @returns {Promise<*>} The result of the operation.
 */
async function handleAnalytics(request, env) {
    let data;

    try {
        data = await request.json();
    } catch {
        return errorResponse("Invalid JSON", 400);
    }

    try {
        const result = await env.DB.prepare(`
            INSERT INTO analytics (content)
            VALUES (?)
        `)
        .bind(JSON.stringify(data))
        .run();

        return jsonResponse({
            success: true,
            id: result.meta.last_row_id
        }, 201);

    } catch {
        return errorResponse(
            "Failed to save analytics",
            500
        );
    }
}



/**
 * Decode a Base64URL string into its byte representation.
 * @param {*} value - The value to encode or decode.
 * @returns {*} The result of the operation.
 */
function decodeBase64Url(value) {
    const text = value.replace(/-/g, "+").replace(/_/g, "/");
    const binary = atob(text + "=".repeat((4 - text.length % 4) % 4));
    return Uint8Array.from(binary, character => character.charCodeAt(0));
}

/**
 * Validate the required fields and basic constraints of a comment payload.
 * @param {*} data - Binary data to encode.
 * @returns {boolean} The result of the operation.
 */
function validCommentPayload(data) {
    return data &&
        typeof data.post_id === "string" &&
        /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,199}$/.test(data.post_id) &&
        typeof data.identity_id === "string" &&
        data.identity_id.trim().length > 0 &&
        data.identity_id.length <= 256 &&
        typeof data.content === "string" &&
        data.content.trim().length > 0 &&
        Array.from(data.content).length <= 2000 &&
        typeof data.liked === "boolean" &&
        typeof data.node_url === "string" &&
        typeof data.signature === "string" &&
        typeof data.signed_payload === "string";
}

/**
 * Validate the signed comment fields and verify its ECDSA signature using the public key returned by the supplied identity node.
 * @param {*} data - Binary data to encode.
 * @returns {Promise<*>} The result of the operation.
 */
async function verifyCommentSignature(data) {
    let signed;
    try {
        signed = JSON.parse(data.signed_payload);
    } catch {
        return false;
    }

    if (
        !signed ||
        signed.post_id !== data.post_id ||
        signed.identity_id !== data.identity_id ||
        signed.content !== data.content ||
        signed.liked !== data.liked
    ) {
        return false;
    }

    const signedAlias = Object.prototype.hasOwnProperty.call(signed, "alias");
    if (
        (signedAlias && (typeof signed.alias !== "string" || signed.alias !== data.alias)) ||
        (!signedAlias && data.alias !== undefined)
    ) {
        return false;
    }

    const signedChatInvite = Object.prototype.hasOwnProperty.call(
        signed,
        "allow_chat_invite"
    );

    if (
        (signedChatInvite && (
            typeof signed.allow_chat_invite !== "boolean" ||
            signed.allow_chat_invite !== data.allow_chat_invite
        )) ||
        (!signedChatInvite && data.allow_chat_invite !== undefined)
    ) {
        return false;
    }

    let node;
    try {
        node = new URL(data.node_url);
    } catch {
        return false;
    }

    if (node.protocol !== "https:" || node.username || node.password) {
        return false;
    }

    try {
        const response = await fetch(new URL(
            "/api/keys/" + encodeURIComponent(data.identity_id),
            node.origin
        ));
        if (!response.ok) return false;

        const keyData = await response.json();
        const jwk = keyData?.publicKey;
        if (keyData?.found !== true || jwk?.kty !== "EC" || jwk?.crv !== "P-256") {
            return false;
        }

        const key = await CryptoHandler.import(
            jwk,
            {name:"ECDSA", namedCurve:"P-256"},
            false,
            ["verify"],
            "jwk"
        );

        return await CryptoHandler.ecdsa.verify(
            key,
            decodeBase64Url(data.signature),
            new TextEncoder().encode(data.signed_payload),
            "SHA-256"
        );
    } catch {
        return false;
    }
}

/**
 * Validate, authenticate, and store a comment submission, its public profile, and an optional post like.
 * @param {*} request - The request value used by this operation.
 * @param {*} env - The env value used by this operation.
 * @returns {Promise<*>} The result of the operation.
 */
async function handleCommentSubmission(request, env) {
    let data;
    try {
        data = await request.json();
    } catch {
        return errorResponse("Invalid JSON", 400);
    }

    if (!validCommentPayload(data)) {
        return errorResponse("Invalid comment data", 400);
    }
    if (data.alias !== undefined &&
        (typeof data.alias !== "string" || !data.alias.trim() || data.alias.length > 100)) {
        return errorResponse("Invalid public alias", 400);
    }
    if (data.avatar !== undefined &&
        (typeof data.avatar !== "string" || !data.avatar.startsWith("data:image/webp;base64,"))) {
        return errorResponse("Invalid avatar", 400);
    }
    if (
        data.allow_chat_invite !== undefined &&
        typeof data.allow_chat_invite !== "boolean"
    ) {
        return errorResponse("Invalid chat invitation permission", 400);
    }
    if (!(await verifyCommentSignature(data))) {
        return errorResponse("Invalid identity signature", 401);
    }

    const id = crypto.randomUUID();
    const statements = [
        env.DB.prepare(
            "INSERT INTO comment_profiles " +
            "(identity_id, alias, avatar, allow_chat_invite, updated_at) " +
            "VALUES (?, ?, ?, COALESCE(?, 0), strftime('%Y-%m-%dT%H:%M:%fZ', 'now')) " +
            "ON CONFLICT(identity_id) DO UPDATE SET alias=excluded.alias, " +
            "avatar=excluded.avatar, " +
            "allow_chat_invite=COALESCE(?, comment_profiles.allow_chat_invite), " +
            "updated_at=excluded.updated_at"
        ).bind(
            data.identity_id,
            data.alias?.trim() || null,
            data.avatar || null,
            data.allow_chat_invite === undefined
                ? null
                : Number(data.allow_chat_invite),
            data.allow_chat_invite === undefined
                ? null
                : Number(data.allow_chat_invite)
        ),
        env.DB.prepare(
            "INSERT INTO comments (id, post_id, identity_id, content, status) " +
            "VALUES (?, ?, ?, ?, 'pending')"
        ).bind(id, data.post_id, data.identity_id, data.content.trim())
    ];

    if (data.liked) {
        statements.push(env.DB.prepare(
            "INSERT INTO post_likes (post_id, total) VALUES (?, 1) " +
            "ON CONFLICT(post_id) DO UPDATE SET total=total+1"
        ).bind(data.post_id));
    }

    try {
        await env.DB.batch(statements);
        return jsonResponse({success:true, id, status:"pending"}, 201);
    } catch {
        return errorResponse("Failed to save comment", 500);
    }
}

/**
 * Retrieve the approved comments and like total for a post using validated pagination.
 * @param {*} env - The env value used by this operation.
 * @param {*} url - The url value used by this operation.
 * @returns {Promise<*>} The result of the operation.
 */
async function handlePublicComments(env, url) {
    const postId = url.searchParams.get("post_id");
    const pageText = url.searchParams.get("page") ?? "1";
    const limitText = url.searchParams.get("limit") ?? "20";
    const page = Number(pageText);
    const limit = Number(limitText);

    if (typeof postId !== "string" ||
        !/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,199}$/.test(postId)) {
        return errorResponse("Invalid post ID", 400);
    }
    if (!/^[1-9]\d*$/.test(pageText) || !Number.isSafeInteger(page) ||
        !/^[1-9]\d*$/.test(limitText) || !Number.isSafeInteger(limit) || limit > 50) {
        return errorResponse("Invalid pagination", 400);
    }

    const offset = (page - 1) * limit;
    try {
        const count = await env.DB.prepare(
            "SELECT COUNT(*) AS total FROM comments WHERE post_id=? AND status='approved'"
        ).bind(postId).first();
        const likes = await env.DB.prepare(
            "SELECT total FROM post_likes WHERE post_id=?"
        ).bind(postId).first();
        const result = await env.DB.prepare(
            "SELECT c.id, c.identity_id, p.alias, p.avatar, p.allow_chat_invite, " +
            "c.content, c.created_at " +
            "FROM comments c LEFT JOIN comment_profiles p ON p.identity_id=c.identity_id " +
            "WHERE c.post_id=? AND c.status='approved' " +
            "ORDER BY c.created_at DESC, c.id DESC LIMIT ? OFFSET ?"
        ).bind(postId, limit, offset).all();
        const total = count?.total || 0;

        return jsonResponse({
            comments:result.results,
            page,
            limit,
            total,
            has_more:offset + result.results.length < total,
            likes:likes?.total || 0
        });
    } catch {
        return errorResponse("Failed to retrieve comments", 500);
    }
}

/**
 * Retrieve administrator comments with optional status filtering and pagination.
 * @param {*} env - The env value used by this operation.
 * @param {*} url - The url value used by this operation.
 * @returns {Promise<*>} The result of the operation.
 */
async function listAdminComments(env, url) {
    const pageText = url.searchParams.get("page") ?? "1";
    const limitText = url.searchParams.get("limit") ?? "25";
    const status = url.searchParams.get("status") ?? "all";
    const page = Number(pageText);
    const limit = Number(limitText);

    if (!/^[1-9]\d*$/.test(pageText) || !Number.isSafeInteger(page) ||
        !/^[1-9]\d*$/.test(limitText) || !Number.isSafeInteger(limit) ||
        limit > 100 || !["all","pending","approved","rejected"].includes(status)) {
        return errorResponse("Invalid pagination or status", 400);
    }

    const filtered = status !== "all";
    const offset = (page - 1) * limit;
    try {
        const count = await env.DB.prepare(
            "SELECT COUNT(*) AS total FROM comments " + (filtered ? "WHERE status=?" : "")
        ).bind(...(filtered ? [status] : [])).first();
        const result = await env.DB.prepare(
            "SELECT c.id, c.post_id, c.content, c.identity_id, p.alias, p.avatar, " +
            "c.created_at, c.status FROM comments c " +
            "LEFT JOIN comment_profiles p ON p.identity_id=c.identity_id " +
            (filtered ? "WHERE c.status=? " : "") +
            "ORDER BY c.created_at DESC, c.id DESC LIMIT ? OFFSET ?"
        ).bind(...(filtered ? [status, limit, offset] : [limit, offset])).all();
        const total = count?.total || 0;
        return jsonResponse({
            comments:result.results, page, limit, total,
            has_more:offset + result.results.length < total, status
        });
    } catch {
        return errorResponse("Failed to retrieve comments", 500);
    }
}

/**
 * Retrieve one comment for administrator review.
 * @param {*} env - The env value used by this operation.
 * @param {*} id - The id value used by this operation.
 * @returns {Promise<*>} The result of the operation.
 */
async function getAdminComment(env, id) {
    try {
        const comment = await env.DB.prepare(
            "SELECT c.id, c.post_id, c.content, c.identity_id, p.alias, p.avatar, " +
            "c.created_at, c.status FROM comments c " +
            "LEFT JOIN comment_profiles p ON p.identity_id=c.identity_id WHERE c.id=?"
        ).bind(id).first();
        return comment
            ? jsonResponse({comment})
            : errorResponse("Comment not found", 404);
    } catch {
        return errorResponse("Failed to retrieve comment", 500);
    }
}

/**
 * Change a comment's moderation status to approved or rejected.
 * @param {*} request - The request value used by this operation.
 * @param {*} env - The env value used by this operation.
 * @param {*} id - The id value used by this operation.
 * @returns {Promise<*>} The result of the operation.
 */
async function updateAdminComment(request, env, id) {
    let data;
    try {
        data = await request.json();
    } catch {
        return errorResponse("Invalid JSON", 400);
    }
    if (!["approved","rejected"].includes(data?.status)) {
        return errorResponse("Invalid comment status", 400);
    }
    try {
        const result = await env.DB.prepare(
            "UPDATE comments SET status=? WHERE id=?"
        ).bind(data.status, id).run();
        if (result.meta.changes === 0) return errorResponse("Comment not found", 404);
        return jsonResponse({success:true, id, status:data.status});
    } catch {
        return errorResponse("Failed to update comment", 500);
    }
}

/**
 * Delete one comment by its identifier.
 * @param {*} env - The env value used by this operation.
 * @param {*} id - The id value used by this operation.
 * @returns {Promise<*>} The result of the operation.
 */
async function deleteAdminComment(env, id) {
    try {
        const result = await env.DB.prepare(
            "DELETE FROM comments WHERE id=?"
        ).bind(id).run();
        if (result.meta.changes === 0) return errorResponse("Comment not found", 404);
        return jsonResponse({success:true, id});
    } catch {
        return errorResponse("Failed to delete comment", 500);
    }
}

/**
 * Authenticate and route an administrator comment-management request.
 * @param {*} request - The request value used by this operation.
 * @param {*} env - The env value used by this operation.
 * @param {*} id - The id value used by this operation.
 * @param {*} url - The url value used by this operation.
 * @returns {Promise<*>} The result of the operation.
 */
async function handleAdminCommentsRequest(request, env, id, url) {
    const auth = await authenticateAdmin(request, env);
    if (auth) return auth;
    const method = request.method.toUpperCase();
    if (!id && method === "GET") return listAdminComments(env, url);
    if (id && method === "GET") return getAdminComment(env, id);
    if (id && method === "PATCH") return updateAdminComment(request, env, id);
    if (id && method === "DELETE") return deleteAdminComment(env, id);
    return errorResponse("Method Not Allowed", 405);
}


// ============================================================
// ADMIN HANDLERS
// ============================================================

// ------------------------------------------------------------
// LIST RECORDS
// ------------------------------------------------------------

/**
 * Retrieve a paginated list of records from an allowed administrative table.
 * @param {*} env - The env value used by this operation.
 * @param {*} table - The table value used by this operation.
 * @param {*} page - The page value used by this operation.
 * @returns {Promise<*>} The result of the operation.
 */
async function listRecords(env, table, page) {
    const offset = (page - 1) * PAGE_SIZE;

    try {
        const count = await env.DB.prepare(`
            SELECT COUNT(*) AS total
            FROM ${table}
        `).first();

        const result = await env.DB.prepare(`
            SELECT *
            FROM ${table}
            ORDER BY created_at DESC, id DESC
            LIMIT ? OFFSET ?
        `)
        .bind(PAGE_SIZE, offset)
        .all();

        const total = count.total;

        return jsonResponse({
            success: true,
            results: result.results,
            pagination: {
                page,
                limit: PAGE_SIZE,
                total,
                totalPages: Math.ceil(total / PAGE_SIZE)
            }
        });

    } catch {
        return errorResponse(
            "Failed to retrieve records",
            500
        );
    }
}


// ------------------------------------------------------------
// GET RECORD
// ------------------------------------------------------------

/**
 * Retrieve one record from an allowed administrative table.
 * @param {*} env - The env value used by this operation.
 * @param {*} table - The table value used by this operation.
 * @param {*} id - The id value used by this operation.
 * @returns {Promise<*>} The result of the operation.
 */
async function getRecord(env, table, id) {
    try {
        const result = await env.DB.prepare(`
            SELECT *
            FROM ${table}
            WHERE id = ?
        `)
        .bind(Number(id))
        .first();

        if (!result) {
            return errorResponse(
                "Record not found",
                404
            );
        }

        return jsonResponse({
            success: true,
            record: result
        });

    } catch {
        return errorResponse(
            "Failed to retrieve record",
            500
        );
    }
}


// ------------------------------------------------------------
// DELETE SINGLE RECORD
// ------------------------------------------------------------

/**
 * Delete one record from an allowed administrative table.
 * @param {*} env - The env value used by this operation.
 * @param {*} table - The table value used by this operation.
 * @param {*} id - The id value used by this operation.
 * @returns {Promise<*>} The result of the operation.
 */
async function deleteRecord(env, table, id) {
    try {
        const result = await env.DB.prepare(`
            DELETE FROM ${table}
            WHERE id = ?
        `)
        .bind(Number(id))
        .run();

        if (result.meta.changes === 0) {
            return errorResponse(
                "Record not found",
                404
            );
        }

        return jsonResponse({
            success: true,
            id: Number(id)
        });

    } catch {
        return errorResponse(
            "Failed to delete record",
            500
        );
    }
}


// ------------------------------------------------------------
// DELETE RECORDS BY PERIOD
// ------------------------------------------------------------

/**
 * Delete records whose creation dates fall within the inclusive date range.
 * @param {*} env - The env value used by this operation.
 * @param {*} table - The table value used by this operation.
 * @param {*} from - The from value used by this operation.
 * @param {*} to - The to value used by this operation.
 * @returns {Promise<*>} The result of the operation.
 */
async function deleteRecordsByPeriod(
    env,
    table,
    from,
    to
) {
    if (
        !isValidDate(from) ||
        !isValidDate(to)
    ) {
        return errorResponse(
            "Invalid date range",
            400
        );
    }

    if (from > to) {
        return errorResponse(
            "The start date cannot be later than the end date",
            400
        );
    }

    try {
        const result = await env.DB.prepare(`
            DELETE FROM ${table}
            WHERE date(created_at) >= date(?)
            AND date(created_at) <= date(?)
        `)
        .bind(from, to)
        .run();

        return jsonResponse({
            success: true,
            deleted: result.meta.changes,
            period: {
                from,
                to
            }
        });

    } catch {
        return errorResponse(
            "Failed to delete records by period",
            500
        );
    }
}


// ------------------------------------------------------------
// DELETE ALL RECORDS
// ------------------------------------------------------------

/**
 * Delete all records from the selected administrative table.
 * @param {*} env - The env value used by this operation.
 * @param {*} table - The table value used by this operation.
 * @returns {Promise<*>} The result of the operation.
 */
async function deleteAllRecords(env, table) {
    try {
        const result = await env.DB.prepare(`
            DELETE FROM ${table}
        `).run();

        return jsonResponse({
            success: true,
            deleted: result.meta.changes
        });

    } catch {
        return errorResponse(
            "Failed to delete all records",
            500
        );
    }
}


// ============================================================
// ROUTER
// ============================================================

const publicRoutes = {
    "POST /v1/comments": handleCommentSubmission,
    "POST /v1/feedback": handleFeedback,
    "POST /v1/errors": handleErrors,
    "POST /v1/analytics": handleAnalytics
};


/**
 * Authenticate and route an administrative records request.
 * @param {*} request - The request value used by this operation.
 * @param {*} env - The env value used by this operation.
 * @param {*} resource - The resource value used by this operation.
 * @param {*} id - The id value used by this operation.
 * @param {*} url - The url value used by this operation.
 * @returns {Promise<*>} The result of the operation.
 */
async function handleAdminRequest(
    request,
    env,
    resource,
    id,
    url
) {
    if (!ADMIN_TABLES.includes(resource)) {
        return errorResponse("Not Found", 404);
    }

    const method = request.method.toUpperCase();

    if (method !== "GET" && method !== "DELETE") {
        return errorResponse("Method Not Allowed", 405);
    }

    const authResponse = await authenticateAdmin(
        request,
        env
    );

    if (authResponse) {
        return authResponse;
    }

    if (method === "GET" && !id) {
        const pageParam = url.searchParams.get("page") ?? "1";
        const page = Number(pageParam);

        if (
            !/^[1-9]\d*$/.test(pageParam) ||
            !Number.isSafeInteger(page)
        ) {
            return errorResponse("Invalid page number", 400);
        }

        return listRecords(env, resource, page);
    }

    if (method === "GET" && id) {
        const recordId = Number(id);

        if (
            !Number.isSafeInteger(recordId) ||
            recordId < 1
        ) {
            return errorResponse("Invalid record ID", 400);
        }

        return getRecord(env, resource, recordId);
    }

    if (method === "DELETE" && id) {
        const recordId = Number(id);

        if (
            !Number.isSafeInteger(recordId) ||
            recordId < 1
        ) {
            return errorResponse("Invalid record ID", 400);
        }

        return deleteRecord(env, resource, recordId);
    }

    if (method === "DELETE" && !id) {
        const from = url.searchParams.get("from");
        const to = url.searchParams.get("to");

        if (from !== null || to !== null) {
            if (from === null || to === null) {
                return errorResponse(
                    "Both from and to dates are required",
                    400
                );
            }

            return deleteRecordsByPeriod(
                env,
                resource,
                from,
                to
            );
        }

        return deleteAllRecords(env, resource);
    }

    return errorResponse("Method Not Allowed", 405);
}


/**
 * Validate the request origin and dispatch it to the matching public or administrative route.
 * @param {*} request - The request value used by this operation.
 * @param {*} env - The env value used by this operation.
 * @returns {Promise<*>} The result of the operation.
 */
async function handleRequest(request, env) {
    const origin = request.headers.get("Origin");

    if (origin !== ALLOWED_ORIGIN) {
        return errorResponse("Origin Not Allowed", 403);
    }

    if (request.method.toUpperCase() === "OPTIONS") {
        return corsResponse(handlePreflight(request));
    }

    const url = new URL(request.url);

    const method = request.method.toUpperCase();

    const pathname = url.pathname.replace(/\/+$/, "") || "/";

    const publicHandler = publicRoutes[
        `${method} ${pathname}`
    ];

    if (publicHandler) {
        return corsResponse(
            await publicHandler(request, env)
        );
    }

    if (method === "GET" && pathname === "/v1/comments") {
        return corsResponse(await handlePublicComments(env, url));
    }

    const commentsAdminMatch = pathname.match(
        /^\/v1\/admin\/comments(?:\/([^/]+))?$/
    );

    if (commentsAdminMatch) {
        return corsResponse(await handleAdminCommentsRequest(
            request, env, commentsAdminMatch[1] || null, url
        ));
    }

    const adminMatch = pathname.match(
        /^\/v1\/admin\/(feedback|errors|analytics)(?:\/(\d+))?$/
    );

    if (!adminMatch) {
        return corsResponse(
            errorResponse("Not Found", 404)
        );
    }

    const [, resource, id] = adminMatch;

    const response = await handleAdminRequest(
        request,
        env,
        resource,
        id,
        url
    );

    return corsResponse(response);
}


// ============================================================
// WORKER ENTRY POINT
// ============================================================

export default {
/**
 * Document the fetch operation.
 * @param {Request} request - The incoming HTTP request.
 * @param {Object} env - The Worker environment and configured bindings.
 * @param {ExecutionContext} ctx - The Worker execution context.
 * @returns {Promise<*>} The result of the operation.
 */
    async fetch(request, env, ctx) {
        return handleRequest(request, env);
    }
};
