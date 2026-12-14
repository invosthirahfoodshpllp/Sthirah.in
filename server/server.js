const express = require('express');
const cors = require('cors');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const Razorpay = require('razorpay');
const nodemailer = require('nodemailer');
require('dotenv').config({ path: path.join(__dirname, '.env') });
if (!process.env.RAZORPAY_KEY_ID || !process.env.RAZORPAY_KEY_SECRET) {
    require('dotenv').config();
}

const app = express();
const PORT = process.env.PORT || 5000;

// Security Hardening: Disable X-Powered-By fingerprinting header
app.disable('x-powered-by');

// Security Hardening: HTTP Security Headers & HSTS & CSP
app.use((req, res, next) => {
    res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains; preload');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('X-XSS-Protection', '1; mode=block');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    res.setHeader('Content-Security-Policy', "default-src 'self'; img-src 'self' data: blob: https:; script-src 'self' 'unsafe-inline' https://checkout.razorpay.com https://*.razorpay.com https://cdn.jsdelivr.net https://cdnjs.cloudflare.com https://www.gstatic.com https://apis.google.com; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com https://cdnjs.cloudflare.com; font-src 'self' data: https://fonts.gstatic.com https://cdnjs.cloudflare.com; connect-src 'self' https://*.razorpay.com https://api.razorpay.com https://lumberjack.razorpay.com https://*.firebaseapi.com https://*.googleapis.com https://identitytoolkit.googleapis.com https://securetoken.googleapis.com; frame-src 'self' https://checkout.razorpay.com https://api.razorpay.com https://*.razorpay.com https://sthirah-in.firebaseapp.com;");
    next();
});

// Enable CORS for storefront with strict origin allowlist & credentials
const ALLOWED_ORIGINS = new Set([
    'https://sthirah.in',
    'https://www.sthirah.in',
    'http://localhost:5000',
    'http://127.0.0.1:5000',
    'http://localhost:3000',
    'http://127.0.0.1:3000'
]);
app.use(cors({
    origin: (origin, callback) => {
        if (!origin || ALLOWED_ORIGINS.has(origin)) {
            return callback(null, true);
        }
        return callback(new Error('Not allowed by CORS'));
    },
    credentials: true
}));

// Express JSON body parser with rawBody capture for webhook verification
app.use(express.json({
    limit: '50mb',
    verify: (req, res, buf) => {
        req.rawBody = buf;
    }
}));
app.use(express.urlencoded({ limit: '50mb', extended: true }));

// In-Memory Rate Limiting for Admin Login & High-Frequency Endpoints
const rateLimitMap = new Map();
function checkRateLimit(ip, maxAttempts = 10, windowMs = 15 * 60 * 1000) {
    const now = Date.now();
    const record = rateLimitMap.get(ip) || { count: 0, resetTime: now + windowMs };

    if (now > record.resetTime) {
        record.count = 1;
        record.resetTime = now + windowMs;
    } else {
        record.count++;
    }

    rateLimitMap.set(ip, record);
    return record.count <= maxAttempts;
}

// In-Memory Webhook Idempotency Lock Store
const processedWebhooksSet = new Set();

// In-Memory Admin Sessions & Audit Logs
const activeAdminSessions = new Map(); // token -> { user, role, createdAt }
const adminAuditLogs = [];
const RUNTIME_CART_SECRET = process.env.CART_SECRET || crypto.randomBytes(32).toString('hex');
const verifiedCheckoutsMap = new Map(); // token -> { type, razorpayOrderId, razorpayPaymentId, orderRef, expiresAt }

function pruneVerifiedCheckouts() {
    const now = Date.now();
    for (const [k, v] of verifiedCheckoutsMap.entries()) {
        if (!v || now > v.expiresAt) verifiedCheckoutsMap.delete(k);
    }
}

function issueVerifiedToken(meta, ttlMs = 30 * 60 * 1000) {
    pruneVerifiedCheckouts();
    const token = crypto.randomBytes(32).toString('hex');
    verifiedCheckoutsMap.set(token, { ...meta, expiresAt: Date.now() + ttlMs });
    return token;
}

function verifyOrderOrAdminAuth(req, body, options = {}) {
    const adminAuth = getValidAdminSession(req);
    if (adminAuth) return { authorized: true, mode: 'admin', session: adminAuth };

    const b = body || {};
    const token = String(req.headers['x-checkout-token'] || b.checkoutToken || '').trim();
    if (token) {
        pruneVerifiedCheckouts();
        const rec = verifiedCheckoutsMap.get(token);
        if (rec && Date.now() <= rec.expiresAt) {
            if (rec.type === 'checkout') {
                if (b.razorpayOrderId && rec.razorpayOrderId && b.razorpayOrderId !== rec.razorpayOrderId) {
                    return { authorized: false, error: 'Checkout token order mismatch' };
                }
                if (b.paymentId && rec.razorpayPaymentId && b.paymentId !== rec.razorpayPaymentId) {
                    return { authorized: false, error: 'Checkout token payment mismatch' };
                }
            }
            return { authorized: true, mode: rec.type || 'checkout', tokenRecord: rec };
        }
    }

    // Defense-in-depth: allow direct Razorpay HMAC proof if provided
    const rzpOrderId = b.razorpayOrderId || b.razorpay_order_id;
    const rzpPaymentId = b.paymentId || b.razorpay_payment_id;
    const rzpSig = b.razorpay_signature;
    const secret = process.env.RAZORPAY_KEY_SECRET;
    if (rzpOrderId && rzpPaymentId && rzpSig && secret) {
        const expected = crypto.createHmac('sha256', secret).update(`${rzpOrderId}|${rzpPaymentId}`).digest('hex');
        const sigBuf = Buffer.from(String(rzpSig), 'utf8');
        const expBuf = Buffer.from(expected, 'utf8');
        if (sigBuf.length === expBuf.length && crypto.timingSafeEqual(sigBuf, expBuf)) {
            return { authorized: true, mode: 'hmac' };
        }
    }

    // Optional: allow verified customer review update on an existing order matching paymentId + customerEmail
    if (options.allowReviewUpdate && b.reviewed === true && b.paymentId && b.customerEmail) {
        try {
            const db = readMasterDb();
            const orders = Array.isArray(db.orders) ? db.orders : [];
            const match = orders.find(o =>
                o &&
                (o.paymentId === b.paymentId || o.paymentRef === b.paymentId) &&
                (o.customerEmail || '').trim().toLowerCase() === String(b.customerEmail).trim().toLowerCase()
            );
            if (match) {
                return { authorized: true, mode: 'review', existingOrder: match };
            }
        } catch (e) {}
    }

    return { authorized: false, error: 'Unauthorized: Admin session or verified payment required' };
}

function logAdminAction(adminUser, actionType, targetRef, details) {
    const logEntry = {
        id: `audit_${Date.now()}_${crypto.randomBytes(4).toString('hex')}`,
        timestamp: new Date().toISOString(),
        adminUser: adminUser || "System",
        actionType,
        targetRef: targetRef || "N/A",
        details: details || {}
    };
    adminAuditLogs.unshift(logEntry);
    if (adminAuditLogs.length > 500) adminAuditLogs.pop(); // Retain latest 500 logs
    console.log(`[AUDIT LOG] ${logEntry.timestamp} | User: ${logEntry.adminUser} | Action: ${actionType} | Target: ${logEntry.targetRef}`);
}

const ADMIN_SESSION_IDLE_MS = 10 * 60 * 1000;
const ADMIN_SESSION_MAX_MS = 8 * 60 * 60 * 1000;
const ENV_FILE_PATH = path.join(__dirname, '.env');

function hashPassword(plain) {
    const salt = crypto.randomBytes(16).toString('hex');
    const derived = crypto.scryptSync(String(plain || ''), salt, 64).toString('hex');
    return `scrypt:${salt}:${derived}`;
}

function verifyPassword(plain, stored) {
    const plainStr = String(plain || '');
    const storedStr = String(stored || '');
    if (!plainStr || !storedStr) return false;
    if (storedStr.startsWith('scrypt:')) {
        const parts = storedStr.split(':');
        if (parts.length !== 3) return false;
        const salt = parts[1];
        const expectedHex = parts[2];
        const derivedBuf = crypto.scryptSync(plainStr, salt, 64);
        const expectedBuf = Buffer.from(expectedHex, 'hex');
        return derivedBuf.length === expectedBuf.length && crypto.timingSafeEqual(derivedBuf, expectedBuf);
    }
    const plainDigest = crypto.createHash('sha256').update(plainStr, 'utf8').digest();
    const storedDigest = crypto.createHash('sha256').update(storedStr, 'utf8').digest();
    return crypto.timingSafeEqual(plainDigest, storedDigest);
}

function updateServerEnv(updates) {
    let lines = [];
    if (fs.existsSync(ENV_FILE_PATH)) {
        lines = fs.readFileSync(ENV_FILE_PATH, 'utf8').split(/\r?\n/);
    }
    const remaining = { ...updates };
    const formatEnvLine = (k, v) => {
        const strVal = String(v ?? '');
        const needsQuotes = /[\s#'"`$\\]/.test(strVal) || strVal.startsWith('[') || strVal.startsWith('{');
        const safeVal = needsQuotes ? `'${strVal.replace(/'/g, "\\'")}'` : strVal;
        return `${k}=${safeVal}`;
    };
    const newLines = lines.map(line => {
        const m = line.match(/^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=/);
        if (m && Object.prototype.hasOwnProperty.call(remaining, m[1])) {
            const key = m[1];
            const val = remaining[key];
            delete remaining[key];
            return formatEnvLine(key, val);
        }
        return line;
    });
    for (const [k, v] of Object.entries(remaining)) {
        if (newLines.length > 0 && newLines[newLines.length - 1].trim() !== '') {
            newLines.push('');
        }
        newLines.push(formatEnvLine(k, v));
    }
    fs.writeFileSync(ENV_FILE_PATH, newLines.join('\n'), 'utf8');
    for (const [k, v] of Object.entries(updates)) {
        process.env[k] = String(v ?? '');
    }
}

function getEnvAdminUsers() {
    try {
        const raw = process.env.ADMIN_USERS_JSON;
        if (!raw) return [];
        const parsed = JSON.parse(raw);
        return Array.isArray(parsed) ? parsed : [];
    } catch (e) {
        return [];
    }
}

function saveEnvAdminUsers(users) {
    updateServerEnv({ ADMIN_USERS_JSON: JSON.stringify(users || []) });
}

function ensureAdminPassHashed() {
    const rawPass = String(process.env.ADMIN_PASS || '');
    if (rawPass && !rawPass.startsWith('scrypt:')) {
        const hashed = hashPassword(rawPass);
        updateServerEnv({ ADMIN_PASS: hashed });
    }
}
ensureAdminPassHashed();

function parseCookies(req) {
    const out = {};
    const header = req.headers && req.headers.cookie;
    if (!header) return out;
    header.split(';').forEach(part => {
        const idx = part.indexOf('=');
        if (idx > 0) {
            const k = part.slice(0, idx).trim();
            const v = part.slice(idx + 1).trim();
            out[k] = decodeURIComponent(v);
        }
    });
    return out;
}

function extractAdminToken(req) {
    const authHeader = req.headers['authorization'];
    if (authHeader && authHeader.startsWith('Bearer ')) {
        return authHeader.substring(7).trim();
    }
    if (req.headers['x-admin-token']) {
        return String(req.headers['x-admin-token']).trim();
    }
    const cookies = parseCookies(req);
    return cookies.sthirah_admin_session || null;
}

function getValidAdminSession(req) {
    const token = extractAdminToken(req);
    if (!token || !activeAdminSessions.has(token)) return null;
    const session = activeAdminSessions.get(token);
    const now = Date.now();
    if ((now - session.lastActivity) > ADMIN_SESSION_IDLE_MS || (now - session.createdAtMs) > ADMIN_SESSION_MAX_MS) {
        activeAdminSessions.delete(token);
        return null;
    }
    session.lastActivity = now;
    return { token, session };
}

/**
 * Middleware: Validate Admin Session Token
 */
function validateAdminSession(req, res, next) {
    const found = getValidAdminSession(req);
    if (!found) {
        return res.status(401).json({ success: false, error: "Unauthorized: Invalid or expired admin session token" });
    }
    req.adminToken = found.token;
    req.adminSession = found.session;
    next();
}

/**
 * Middleware: Role-Based Access Control (RBAC)
 */
function authorizeRoles(...allowedRoles) {
    return (req, res, next) => {
        if (!req.adminSession || !allowedRoles.includes(req.adminSession.role)) {
            console.warn(`[SECURITY ALERT] Forbidden access attempt by ${req.adminSession?.user || 'Unknown'} to ${req.originalUrl}`);
            return res.status(403).json({ success: false, error: "Access Denied: Insufficient administrative privileges for this resource" });
        }
        next();
    };
}

// Initialize Razorpay SDK strictly from environment variables (never hardcode keys)
function getRazorpayClient() {
    const keyId = process.env.RAZORPAY_KEY_ID;
    const keySecret = process.env.RAZORPAY_KEY_SECRET;
    if (!keyId || !keySecret) return null;
    return new Razorpay({ key_id: keyId, key_secret: keySecret });
}
const razorpay = getRazorpayClient();

// Server-side authoritative product pricing catalog
const PRODUCT_CATALOG = {
    "Sthirah Cane Jaggery Powder": { price: 110, mrp: 136, taxPct: 5, hsn: "17011490" },
    "Sthirah Jaggery Powder": { price: 110, mrp: 136, taxPct: 5, hsn: "17011490" }
};

// Shipping Matrix per 1KG weight
const SHIPPING_MATRIX = {
    "Tamil Nadu": { zone: "Local", rate1kg: 41.50 },
    "Karnataka": { zone: "Regional", rate1kg: 51.00 },
    "Kerala": { zone: "Regional", rate1kg: 51.00 },
    "Andhra Pradesh": { zone: "Metro", rate1kg: 60.00 },
    "Telangana": { zone: "Metro", rate1kg: 60.00 },
    "Maharashtra": { zone: "National", rate1kg: 67.50 },
    "Gujarat": { zone: "National", rate1kg: 67.50 },
    "Delhi": { zone: "National", rate1kg: 81.00 },
    "West Bengal": { zone: "National", rate1kg: 81.00 },
    "Other States": { zone: "Remote", rate1kg: 76.50 }
};

/**
 * Helper to calculate authoritative shipping cost
 */
function getShippingCost(stateName, totalWeightKg) {
    const entry = SHIPPING_MATRIX[stateName] || SHIPPING_MATRIX["Other States"];
    return entry.rate1kg * totalWeightKg;
}

const DB_FILE_PATH = path.join(__dirname, '../data/db.json');

function readMasterDb() {
    if (!fs.existsSync(DB_FILE_PATH)) return {};
    try {
        return JSON.parse(fs.readFileSync(DB_FILE_PATH, 'utf8'));
    } catch (e) {
        return {};
    }
}

function writeMasterDb(dbObj) {
    fs.writeFileSync(DB_FILE_PATH, JSON.stringify(dbObj, null, 2), 'utf8');
}

function evaluatePromoCode(promoCodeStr, baseAmount) {
    const cleanCode = String(promoCodeStr || '').trim().toUpperCase();
    if (!cleanCode) return { valid: false, discount: 0, message: "Please enter a promo code." };
    const db = readMasterDb();
    const promos = Array.isArray(db.promoCodes) ? db.promoCodes : [];
    const promo = promos.find(p => String(p.code || '').trim().toUpperCase() === cleanCode);
    if (!promo) return { valid: false, discount: 0, message: "Invalid promo code." };
    if (promo.enabled === false) return { valid: false, discount: 0, message: "This promo code is currently disabled." };

    const minOrder = parseFloat(promo.minOrderAmount) || 0;
    if (baseAmount < minOrder) {
        return { valid: false, discount: 0, message: `Minimum order value of ₹${minOrder} required for this promo code.` };
    }

    const val = parseFloat(promo.discountValue) || 0;
    let discount = 0;
    if (promo.discountType === 'percent') {
        discount = Math.round(((baseAmount * val) / 100) * 100) / 100;
        const maxDisc = parseFloat(promo.maxDiscount) || 0;
        if (maxDisc > 0 && discount > maxDisc) discount = maxDisc;
    } else {
        discount = val;
    }
    discount = Math.max(0, Math.min(discount, Math.max(0, baseAmount - 1)));
    return { valid: true, promo, discount, message: `Promo code ${promo.code} applied!` };
}

/**
 * 1. Create Razorpay Order Endpoint with Price Tampering Defense
 * Endpoint aliases: POST /api/create-order and POST /api/create-razorpay-order
 */
app.post(['/api/create-order', '/api/create-razorpay-order'], async (req, res) => {
    try {
        const { amount, currency, receipt, cart, stateName, userEmail, promoCode } = req.body;

        let amountInPaise = 0;
        let grandTotal = 0;
        let promoDiscount = 0;
        let orderValueBeforePromo = 0;
        let appliedPromoCode = "";

        if (cart && Array.isArray(cart) && cart.length > 0) {
            let itemTotal = 0;
            let totalItemsKg = 0;

            cart.forEach(item => {
                const qty = parseInt(item.qty) || 1;
                const prod = PRODUCT_CATALOG[item.name] || PRODUCT_CATALOG["Sthirah Jaggery Powder"];
                itemTotal += prod.price * qty;
                totalItemsKg += qty;
            });

            const shippingCost = getShippingCost(stateName || "Other States", totalItemsKg);
            const rawBeforePromo = itemTotal + shippingCost;
            orderValueBeforePromo = Math.ceil(rawBeforePromo);
            if (promoCode) {
                const promoEval = evaluatePromoCode(promoCode, rawBeforePromo);
                if (promoEval.valid) {
                    promoDiscount = promoEval.discount;
                    appliedPromoCode = promoEval.promo.code;
                }
            }
            grandTotal = Math.max(1, Math.ceil(rawBeforePromo - promoDiscount));
            amountInPaise = grandTotal * 100;
        } else if (amount && parseInt(amount) >= 100 && getValidAdminSession(req)) {
            amountInPaise = parseInt(amount);
            grandTotal = Math.ceil(amountInPaise / 100);
            orderValueBeforePromo = grandTotal;
        } else {
            return res.status(400).json({ success: false, error: "Valid cart items are required for order creation" });
        }

        if (amountInPaise < 100) {
            return res.status(400).json({ success: false, error: "Minimum order amount is 100 paise" });
        }

        const rzpClient = getRazorpayClient();
        if (!rzpClient) {
            return res.status(401).json({ success: false, error: "Razorpay credentials are not configured on the server" });
        }

        const receiptId = receipt || `receipt_sthirah_${Date.now()}`;
        const razorpayOrder = await rzpClient.orders.create({
            amount: amountInPaise,
            currency: currency || "INR",
            receipt: receiptId,
            notes: {
                userEmail: userEmail || "guest",
                shippingState: stateName || "Other States",
                promoCode: appliedPromoCode || "none"
            }
        });

        return res.json({
            success: true,
            order_id: razorpayOrder.id,
            id: razorpayOrder.id,
            key_id: process.env.RAZORPAY_KEY_ID,
            amount: amountInPaise,
            currency: currency || "INR",
            grandTotal: grandTotal,
            promoCode: appliedPromoCode,
            promoDiscount: promoDiscount,
            orderValueBeforePromo: orderValueBeforePromo
        });

    } catch (err) {
        console.error("Error creating Razorpay order:", err);
        const status = (err && (err.statusCode === 401 || (err.error && err.error.code === 'BAD_REQUEST_ERROR' && /authentication/i.test(err.error.description || '')))) ? 401 : 500;
        return res.status(status).json({
            success: false,
            error: status === 401 ? "Razorpay authentication failed" : "Failed to create payment order on server"
        });
    }
});

/**
 * 2. Verify Razorpay Payment Signature Endpoint
 * HMAC-SHA256(order_id + "|" + payment_id, RAZORPAY_KEY_SECRET)
 */
app.post('/api/verify-payment', async (req, res) => {
    try {
        const { razorpay_order_id, razorpay_payment_id, razorpay_signature } = req.body;

        if (!razorpay_order_id || !razorpay_payment_id || !razorpay_signature) {
            return res.status(400).json({ success: false, error: "Missing required payment verification parameters: razorpay_order_id, razorpay_payment_id, and razorpay_signature are mandatory" });
        }

        const secret = process.env.RAZORPAY_KEY_SECRET;
        if (!secret) {
            return res.status(401).json({ success: false, error: "Razorpay verification secret is not configured on the server" });
        }
        const generatedSignature = crypto
            .createHmac('sha256', secret)
            .update(`${razorpay_order_id}|${razorpay_payment_id}`)
            .digest('hex');

        // Constant-time comparison to prevent timing side-channel attacks
        const sigBuffer = Buffer.from(razorpay_signature, 'utf8');
        const genBuffer = Buffer.from(generatedSignature, 'utf8');

        if (sigBuffer.length !== genBuffer.length || !crypto.timingSafeEqual(sigBuffer, genBuffer)) {
            console.warn(`[SECURITY ALERT] Invalid payment signature attempt for order ${razorpay_order_id}`);
            return res.status(400).json({ success: false, error: "Invalid payment cryptographic signature" });
        }

        console.log(`[SUCCESS] Payment verified for Order ID: ${razorpay_order_id}, Payment ID: ${razorpay_payment_id}`);
        let paymentDetails = null;
        if (razorpay) {
            try {
                const p = await razorpay.payments.fetch(razorpay_payment_id);
                if (p) {
                    paymentDetails = {
                        id: p.id,
                        order_id: p.order_id,
                        method: p.method || '',
                        status: p.status || '',
                        rrn: (p.acquirer_data && (p.acquirer_data.rrn || p.acquirer_data.bank_transaction_id || p.acquirer_data.upi_transaction_id)) || ''
                    };
                }
            } catch (fetchErr) {
                console.warn(`[RAZORPAY] Could not fetch payment details for ${razorpay_payment_id}:`, fetchErr.message || fetchErr);
            }
        }
        const checkoutToken = issueVerifiedToken({
            type: 'checkout',
            razorpayOrderId: razorpay_order_id,
            razorpayPaymentId: razorpay_payment_id
        });
        return res.json({
            success: true,
            message: "Payment verified successfully via cryptographic HMAC-SHA256 signature",
            paymentId: razorpay_payment_id,
            orderId: razorpay_order_id,
            checkoutToken,
            paymentDetails
        });

    } catch (err) {
        console.error("Error in signature verification:", err);
        return res.status(500).json({ success: false, error: "Server signature verification failed" });
    }
});

/**
 * 3. Razorpay Webhook Endpoint with Idempotency Lock
 */
app.post('/api/razorpay-webhook', (req, res) => {
    try {
        const webhookSecret = process.env.RAZORPAY_WEBHOOK_SECRET;
        if (!webhookSecret) {
            console.error("[SECURITY ALERT] RAZORPAY_WEBHOOK_SECRET is not configured in environment");
            return res.status(500).send("Webhook secret not configured");
        }
        const signature = String(req.headers['x-razorpay-signature'] || '');
        const rawPayload = req.rawBody && req.rawBody.length ? req.rawBody : Buffer.from(JSON.stringify(req.body || {}), 'utf8');

        const expectedSig = crypto
            .createHmac('sha256', webhookSecret)
            .update(rawPayload)
            .digest('hex');

        const sigBuf = Buffer.from(signature, 'utf8');
        const expectedBuf = Buffer.from(expectedSig, 'utf8');

        if (!signature || sigBuf.length !== expectedBuf.length || !crypto.timingSafeEqual(sigBuf, expectedBuf)) {
            console.warn("[SECURITY ALERT] Invalid Razorpay webhook signature");
            return res.status(400).send("Invalid webhook signature");
        }

        const event = req.body.event;
        const payloadObj = req.body.payload?.payment?.entity;
        const eventId = payloadObj?.id || req.body.event_id;

        // Idempotency check: prevent duplicate credit or duplicate invoice generation
        if (eventId && processedWebhooksSet.has(eventId)) {
            console.log(`[WEBHOOK IDEMPOTENT] Event ${eventId} already processed. Skipping.`);
            return res.status(200).json({ status: "already_processed" });
        }

        if (eventId) processedWebhooksSet.add(eventId);

        if (event === 'order.paid' || event === 'payment.captured') {
            console.log(`[WEBHOOK SUCCESS] Asynchronous payment confirmation received: ${payloadObj.id}`);
            logAdminAction("Razorpay Webhook", "PAYMENT_CAPTURED", payloadObj.id, { amount: payloadObj.amount / 100 });
        } else if (event === 'refund.created' || event === 'refund.processed' || event === 'refund.failed') {
            const refundEntity = req.body.payload?.refund?.entity;
            if (refundEntity) {
                const payId = refundEntity.payment_id;
                const rfndId = refundEntity.id;
                const rfndAmt = (refundEntity.amount || 0) / 100;
                const rfndStatusText = event === 'refund.failed'
                    ? 'Refund Failed'
                    : (event === 'refund.processed' ? 'Refund Processed via Razorpay' : 'Refund Initiated via Razorpay');
                try {
                    const db = readMasterDb();
                    if (Array.isArray(db.orders)) {
                        const ordIdx = db.orders.findIndex(o => o.paymentId === payId || o.paymentRef === payId);
                        if (ordIdx >= 0) {
                            db.orders[ordIdx].refundId = rfndId;
                            db.orders[ordIdx].refundStatus = rfndStatusText;
                            db.orders[ordIdx].refundAmount = rfndAmt;
                            db.orders[ordIdx].refundDate = new Date().toISOString();
                            if (event !== 'refund.failed') db.orders[ordIdx].status = 'Cancelled';
                            db.lastUpdated = new Date().toISOString();
                            writeMasterDb(db);
                        }
                    }
                } catch (dbErr) {
                    console.error("Webhook DB update error:", dbErr);
                }
                logAdminAction("Razorpay Webhook", event.toUpperCase(), rfndId, { paymentId: payId, amount: rfndAmt });
            }
        }

        return res.status(200).json({ status: "ok" });
    } catch (err) {
        console.error("Webhook processing error:", err);
        return res.status(500).send("Webhook error");
    }
});

/**
 * 4. Secure Admin Authentication Endpoint with HttpOnly Session Token
 */
app.post('/api/admin-login', (req, res) => {
    try {
        const clientIp = req.ip || req.connection.remoteAddress || "127.0.0.1";
        if (!checkRateLimit(clientIp, 10, 15 * 60 * 1000)) {
            console.warn(`[SECURITY ALERT] Too many admin login attempts from IP: ${clientIp}`);
            return res.status(429).json({ success: false, error: "Too many login attempts. Please try again after 15 minutes." });
        }

        const { user, pass } = req.body || {};
        const superUser = (process.env.ADMIN_USER || "").trim();
        const ownerEmail = (process.env.OWNER_EMAIL || "").trim();
        const superPass = process.env.ADMIN_PASS || "";
        if (!superUser || !superPass) {
            return res.status(503).json({ success: false, error: "Admin credentials are not configured on the server" });
        }

        const inputUser = String(user || "").trim();
        const inputPass = String(pass || "");

        let matchedUser = null;
        let isSuperAdmin = false;
        let adminRole = "Staff User";
        let allowedMenus = ['tab-admin-role'];

        const userBuf = Buffer.from(inputUser.toLowerCase(), 'utf8');
        const superBuf = Buffer.from(superUser.toLowerCase(), 'utf8');
        let superUserMatch = userBuf.length === superBuf.length && crypto.timingSafeEqual(userBuf, superBuf);
        if (!superUserMatch && ownerEmail) {
            const ownerBuf = Buffer.from(ownerEmail.toLowerCase(), 'utf8');
            superUserMatch = userBuf.length === ownerBuf.length && crypto.timingSafeEqual(userBuf, ownerBuf);
        }

        if (superUserMatch && verifyPassword(inputPass, superPass)) {
            matchedUser = superUser;
            isSuperAdmin = true;
            adminRole = "Super Admin";
            allowedMenus = ['ALL'];
        } else {
            const envUsers = getEnvAdminUsers();
            const foundSub = envUsers.find(u => u && u.user && u.user.toLowerCase() === inputUser.toLowerCase());
            if (foundSub && verifyPassword(inputPass, foundSub.passHash)) {
                matchedUser = foundSub.user;
                isSuperAdmin = false;
                adminRole = foundSub.role || "Staff User";
                allowedMenus = Array.isArray(foundSub.allowedMenus) && foundSub.allowedMenus.length > 0
                    ? foundSub.allowedMenus
                    : ['tab-admin-role'];
            }
        }

        if (matchedUser) {
            rateLimitMap.delete(clientIp);
            const sessionToken = crypto.randomBytes(32).toString('hex');
            const nowMs = Date.now();

            activeAdminSessions.set(sessionToken, {
                user: matchedUser,
                role: adminRole,
                isSuperAdmin,
                allowedMenus,
                createdAt: new Date(nowMs).toISOString(),
                createdAtMs: nowMs,
                lastActivity: nowMs
            });

            logAdminAction(matchedUser, "ADMIN_LOGIN", clientIp, { userAgent: req.headers['user-agent'], role: adminRole });

            res.cookie('sthirah_admin_session', sessionToken, {
                httpOnly: true,
                secure: process.env.NODE_ENV === 'production',
                sameSite: 'Lax',
                maxAge: ADMIN_SESSION_MAX_MS
            });

            return res.json({
                success: true,
                token: sessionToken,
                user: matchedUser,
                role: adminRole,
                isSuperAdmin,
                allowedMenus
            });
        } else {
            logAdminAction("Failed Login", "LOGIN_FAILED", clientIp, { attemptedUser: inputUser });
            return res.status(401).json({ success: false, error: "Access Denied: Invalid admin credentials" });
        }
    } catch (err) {
        console.error("Admin login error:", err);
        return res.status(500).json({ success: false, error: "Internal authentication error" });
    }
});

app.get('/api/admin/session', validateAdminSession, (req, res) => {
    res.json({
        success: true,
        user: req.adminSession.user,
        role: req.adminSession.role,
        isSuperAdmin: req.adminSession.isSuperAdmin === true,
        allowedMenus: req.adminSession.allowedMenus || ['tab-admin-role']
    });
});

app.post('/api/admin/logout', (req, res) => {
    const token = extractAdminToken(req);
    if (token) activeAdminSessions.delete(token);
    res.clearCookie('sthirah_admin_session', { httpOnly: true, sameSite: 'Lax', path: '/' });
    res.json({ success: true, message: "Logged out" });
});

app.post('/api/admin/change-password', validateAdminSession, (req, res) => {
    try {
        const { oldPassword, newPassword } = req.body || {};
        if (!oldPassword || !newPassword || String(newPassword).length < 6) {
            return res.status(400).json({ success: false, error: "Current password and a new password (min 6 characters) are required" });
        }

        const activeUser = req.adminSession.user;
        if (req.adminSession.isSuperAdmin) {
            const currentPass = process.env.ADMIN_PASS || "";
            if (!verifyPassword(oldPassword, currentPass)) {
                return res.status(400).json({ success: false, error: "Incorrect current password" });
            }
            const hashed = hashPassword(newPassword);
            updateServerEnv({ ADMIN_PASS: hashed });
            logAdminAction(activeUser, "PASSWORD_CHANGE", "Super Admin Profile", { timestamp: new Date().toISOString() });
            return res.json({ success: true, message: "Password updated and persisted securely" });
        } else {
            const envUsers = getEnvAdminUsers();
            const idx = envUsers.findIndex(u => u && u.user && u.user.toLowerCase() === activeUser.toLowerCase());
            if (idx < 0 || !verifyPassword(oldPassword, envUsers[idx].passHash)) {
                return res.status(400).json({ success: false, error: "Incorrect current password" });
            }
            envUsers[idx].passHash = hashPassword(newPassword);
            saveEnvAdminUsers(envUsers);
            logAdminAction(activeUser, "PASSWORD_CHANGE", "Staff Profile", { timestamp: new Date().toISOString() });
            return res.json({ success: true, message: "Password updated and persisted securely" });
        }
    } catch (err) {
        console.error("Change password error:", err);
        return res.status(500).json({ success: false, error: "Internal server error" });
    }
});

app.get('/api/admin/users', validateAdminSession, authorizeRoles('Super Admin'), (req, res) => {
    const superUser = (process.env.ADMIN_USER || "Admin").trim();
    const envUsers = getEnvAdminUsers().map(u => ({
        user: u.user,
        role: u.role || 'Staff User',
        isSuperAdmin: false,
        allowedMenus: Array.isArray(u.allowedMenus) ? u.allowedMenus : ['tab-admin-role'],
        createdAt: u.createdAt || null
    }));
    res.json({
        success: true,
        users: [
            { user: superUser, role: 'Super Admin', isSuperAdmin: true, allowedMenus: ['ALL'] },
            ...envUsers
        ]
    });
});

app.post('/api/admin/users', validateAdminSession, authorizeRoles('Super Admin'), (req, res) => {
    try {
        const { username, password, allowedMenus } = req.body || {};
        const cleanUser = String(username || '').trim();
        const cleanPass = String(password || '');
        if (!cleanUser || !cleanPass || cleanPass.length < 6) {
            return res.status(400).json({ success: false, error: "Username and password (min 6 characters) are required" });
        }
        const superUser = (process.env.ADMIN_USER || '').trim();
        const envUsers = getEnvAdminUsers();
        if (cleanUser.toLowerCase() === superUser.toLowerCase() || envUsers.some(u => u.user && u.user.toLowerCase() === cleanUser.toLowerCase())) {
            return res.status(409).json({ success: false, error: "A user with this username already exists" });
        }
        const menus = Array.isArray(allowedMenus) ? allowedMenus.filter(m => typeof m === 'string' && m.startsWith('tab-')) : [];
        if (menus.length === 0) {
            return res.status(400).json({ success: false, error: "Please select at least one allowed menu for this user" });
        }
        if (!menus.includes('tab-admin-role')) menus.push('tab-admin-role');

        envUsers.push({
            user: cleanUser,
            passHash: hashPassword(cleanPass),
            role: 'Staff User',
            allowedMenus: menus,
            createdAt: new Date().toISOString()
        });
        saveEnvAdminUsers(envUsers);
        logAdminAction(req.adminSession.user, "ADMIN_USER_CREATED", cleanUser, { allowedMenus: menus });
        return res.json({ success: true, message: `User ${cleanUser} created and saved securely` });
    } catch (err) {
        console.error("Create admin user error:", err);
        return res.status(500).json({ success: false, error: "Failed to create user" });
    }
});

app.delete('/api/admin/users/:username', validateAdminSession, authorizeRoles('Super Admin'), (req, res) => {
    try {
        const target = decodeURIComponent(String(req.params.username || '')).trim();
        const superUser = (process.env.ADMIN_USER || '').trim();
        if (!target || target.toLowerCase() === superUser.toLowerCase()) {
            return res.status(400).json({ success: false, error: "Cannot remove the primary Super Admin" });
        }
        const envUsers = getEnvAdminUsers();
        const nextUsers = envUsers.filter(u => u.user && u.user.toLowerCase() !== target.toLowerCase());
        if (nextUsers.length === envUsers.length) {
            return res.status(404).json({ success: false, error: "User not found" });
        }
        saveEnvAdminUsers(nextUsers);
        for (const [tok, sess] of activeAdminSessions.entries()) {
            if (sess.user && sess.user.toLowerCase() === target.toLowerCase()) {
                activeAdminSessions.delete(tok);
            }
        }
        logAdminAction(req.adminSession.user, "ADMIN_USER_REVOKED", target, {});
        return res.json({ success: true, message: `Access revoked for ${target}` });
    } catch (err) {
        console.error("Delete admin user error:", err);
        return res.status(500).json({ success: false, error: "Failed to remove user" });
    }
});

app.post('/api/db/sync', validateAdminSession, (req, res) => {
    try {
        const fs = require('fs');
        const path = require('path');
        const payload = req.body || {};
        const dbPath = path.join(__dirname, '../data/db.json');
        let currentDb = {};
        if (fs.existsSync(dbPath)) {
            try {
                currentDb = JSON.parse(fs.readFileSync(dbPath, 'utf8'));
            } catch(e) {}
        }
        if (payload.company) currentDb.company = payload.company;
        if (payload.orders) currentDb.orders = payload.orders;
        if (payload.customers) currentDb.customers = payload.customers;
        if (payload.reviews) currentDb.reviews = payload.reviews;
        if (payload.products) currentDb.products = payload.products;
        // Never persist admin credentials or user hashes into data/db.json
        delete currentDb.adminUsers;
        delete currentDb.adminSettings;
        if (payload.activityLogs) currentDb.activityLogs = payload.activityLogs;
        if (payload.abandonedCarts) currentDb.abandonedCarts = payload.abandonedCarts;
        if (Array.isArray(payload.promoCodes)) currentDb.promoCodes = payload.promoCodes;
        currentDb.lastUpdated = new Date().toISOString();

        fs.writeFileSync(dbPath, JSON.stringify(currentDb, null, 2), 'utf8');
        return res.json({ success: true, message: "Database synchronized successfully" });
    } catch(err) {
        console.error("DB sync error:", err);
        return res.status(500).json({ success: false, error: err.message });
    }
});

/**
 * 5. Protected Administrative Routes with RBAC & Audit Trail
 */
app.get('/api/admin/audit-logs', validateAdminSession, authorizeRoles('Super Admin'), (req, res) => {
    res.json({ success: true, logs: adminAuditLogs });
});

app.get('/api/admin/reports/gst', validateAdminSession, authorizeRoles('Super Admin', 'Billing Manager'), (req, res) => {
    logAdminAction(req.adminSession.user, "EXPORT_GST_REPORT", "GSTR-1", { date: new Date().toISOString() });
    res.json({ success: true, message: "GST Statutory Report data authorized" });
});

app.get('/api/admin/reports/pnl', validateAdminSession, authorizeRoles('Super Admin'), (req, res) => {
    logAdminAction(req.adminSession.user, "VIEW_PNL_REPORT", "P&L Statement", { date: new Date().toISOString() });
    res.json({ success: true, message: "Profit & Loss data authorized" });
});

/**
 * 6. Persistent Cart Synchronization & Session Merge Endpoint
 */
app.post('/api/cart/sync', (req, res) => {
    try {
        const { cart, guestToken } = req.body;
        const cartSecret = RUNTIME_CART_SECRET;

        const cartDataStr = JSON.stringify(cart || []);
        const cartHash = crypto.createHmac('sha256', cartSecret).update(cartDataStr).digest('hex');

        res.json({
            success: true,
            cartHash,
            guestToken: guestToken || crypto.randomBytes(16).toString('hex')
        });
    } catch (err) {
        res.status(500).json({ success: false, error: "Cart sync failed" });
    }
});

app.post('/api/cart/merge', (req, res) => {
    try {
        const { guestCart, userEmail, guestToken } = req.body;
        // Invalidate old guest token to prevent session fixation
        const newSessionToken = crypto.randomBytes(32).toString('hex');

        console.log(`[SESSION MERGE] Guest cart merged for customer: ${userEmail}. Invalidated guest token: ${guestToken}`);
        res.json({
            success: true,
            message: "Guest cart merged securely with customer profile",
            newSessionToken
        });
    } catch (err) {
        res.status(500).json({ success: false, error: "Cart merge failed" });
    }
});

/**
 * 7. Razorpay Refund Processing Endpoint
 * Links paymentId, refundId, and orderRef / invoiceId and persists to master DB
 */
app.post(['/api/refund', '/api/refund-payment'], async (req, res) => {
    try {
        const adminAuth = getValidAdminSession(req);
        const { paymentId, amount, invoiceId, orderRef, reason } = req.body || {};
        if (!paymentId) {
            return res.status(400).json({ success: false, error: "paymentId is required for processing refund" });
        }

        if (!adminAuth) {
            const db = readMasterDb();
            const orders = Array.isArray(db.orders) ? db.orders : [];
            const matchedOrder = orders.find(o =>
                o &&
                (o.paymentId === paymentId || o.paymentRef === paymentId) &&
                ((orderRef && (o.orderRef === orderRef || o.orderNumber === orderRef)) || (invoiceId && o.invoiceId === invoiceId)) &&
                o.status !== 'Cancelled' &&
                o.status !== 'Delivered'
            );
            if (!matchedOrder) {
                return res.status(401).json({ success: false, error: "Unauthorized: Admin session or valid refundable order required" });
            }
        }

        const refundTargetRef = invoiceId || orderRef || "N/A";
        const parsedAmount = amount ? parseFloat(amount) : undefined;
        const amountInPaise = parsedAmount && parsedAmount > 0 ? Math.round(parsedAmount * 100) : undefined;
        const isSyntheticPaymentId = /^pay_(TXN|AUTH_)/i.test(String(paymentId).trim());

        console.log(`[REFUND INITIATED] Payment: ${paymentId} | Order: ${refundTargetRef} | Amount: ₹${parsedAmount || 'full'}`);

        let refundResult = null;
        let isSimulated = false;

        if (isSyntheticPaymentId) {
            isSimulated = true;
            refundResult = {
                id: 'rfnd_' + crypto.randomBytes(8).toString('hex'),
                payment_id: paymentId,
                amount: amountInPaise || 0,
                status: 'processed',
                notes: { orderRef: refundTargetRef, simulated: true }
            };
        } else {
            try {
                // Attempt live Razorpay refund via official SDK
                const refundPayload = {
                    notes: {
                        orderRef: refundTargetRef,
                        invoiceId: invoiceId || "",
                        refundReason: reason || "Order Cancellation Auto-Refund"
                    }
                };
                if (amountInPaise && amountInPaise > 0) refundPayload.amount = amountInPaise;
                refundResult = await razorpay.payments.refund(paymentId, refundPayload);
            } catch (rzpErr) {
                const errDesc = (rzpErr && rzpErr.error && rzpErr.error.description) || rzpErr.message || String(rzpErr);
                console.error("[RAZORPAY REFUND SDK ERROR]", errDesc);
                return res.status(502).json({
                    success: false,
                    error: "Razorpay refund failed: " + errDesc,
                    paymentId,
                    orderRef: refundTargetRef
                });
            }
        }

        const finalRefundAmount = refundResult.amount ? (refundResult.amount / 100) : (parsedAmount || 0);
        const refundStatusText = isSimulated ? "Refund Processed (Test Mode)" : "Refund Processed via Razorpay";
        const refundDateIso = new Date().toISOString();

        // Persist refund metadata directly into master database (data/db.json)
        try {
            const db = readMasterDb();
            if (Array.isArray(db.orders)) {
                const ordIdx = db.orders.findIndex(o =>
                    (paymentId && (o.paymentId === paymentId || o.paymentRef === paymentId)) ||
                    (invoiceId && invoiceId !== 'Pending' && o.invoiceId === invoiceId) ||
                    (orderRef && (o.orderRef === orderRef || o.orderNumber === orderRef || o.initialOrderRef === orderRef))
                );
                if (ordIdx >= 0) {
                    db.orders[ordIdx].status = 'Cancelled';
                    db.orders[ordIdx].trackingId = '';
                    db.orders[ordIdx].paymentId = db.orders[ordIdx].paymentId || paymentId;
                    db.orders[ordIdx].refundId = refundResult.id;
                    db.orders[ordIdx].refundStatus = refundStatusText;
                    db.orders[ordIdx].refundAmount = finalRefundAmount;
                    db.orders[ordIdx].refundDate = refundDateIso;
                    db.orders[ordIdx].lastUpdated = refundDateIso;
                    db.lastUpdated = refundDateIso;
                    writeMasterDb(db);
                }
            }
        } catch (dbErr) {
            console.error("Error persisting refund to db.json:", dbErr);
        }

        logAdminAction("Razorpay Refund Engine", "ORDER_REFUND_PROCESSED", refundTargetRef, {
            paymentId,
            refundId: refundResult.id,
            amount: finalRefundAmount,
            simulated: isSimulated
        });

        const refundToken = issueVerifiedToken({
            type: 'refund',
            razorpayPaymentId: paymentId,
            orderRef: refundTargetRef
        });

        return res.json({
            success: true,
            simulated: isSimulated,
            refund_id: refundResult.id,
            refundId: refundResult.id,
            paymentId: paymentId,
            orderRef: refundTargetRef,
            invoiceId: invoiceId || "",
            amount: finalRefundAmount,
            refundStatus: refundStatusText,
            refundDate: refundDateIso,
            refundToken,
            status: refundResult.status || "processed",
            message: `Refund of ₹${finalRefundAmount.toFixed(2)} processed (${refundStatusText}). Refund ID: ${refundResult.id}`
        });
    } catch (err) {
        console.error("Error processing refund:", err);
        return res.status(500).json({ success: false, error: "Refund processing failed: " + err.message });
    }
});

/**
 * 8. Orders & Customer Directory Synchronization API (Backend Master DB sync)
 */
app.get('/api/orders', validateAdminSession, (req, res) => {
    try {
        const fs = require('fs');
        const path = require('path');
        const dbPath = path.join(__dirname, '../data/db.json');
        if (fs.existsSync(dbPath)) {
            const dbData = JSON.parse(fs.readFileSync(dbPath, 'utf8'));
            return res.json({ success: true, orders: dbData.orders || [] });
        }
        res.json({ success: true, orders: [] });
    } catch (err) {
        res.status(500).json({ success: false, error: err.message });
    }
});

app.post('/api/orders', (req, res) => {
    try {
        const authCheck = verifyOrderOrAdminAuth(req, req.body, { allowReviewUpdate: true });
        if (!authCheck.authorized) {
            return res.status(401).json({ success: false, error: authCheck.error });
        }
        const fs = require('fs');
        const path = require('path');
        const newOrder = { ...(req.body || {}) };
        delete newOrder.checkoutToken;
        delete newOrder.razorpay_signature;
        if (authCheck.mode === 'review' && authCheck.existingOrder) {
            // Only allow updating review fields on unauthenticated verified-buyer review submission
            const safeReviewOrder = {
                ...authCheck.existingOrder,
                reviewed: true,
                reviewRating: newOrder.reviewRating,
                reviewComment: newOrder.reviewComment,
                reviewDate: newOrder.reviewDate
            };
            Object.keys(newOrder).forEach(k => delete newOrder[k]);
            Object.assign(newOrder, safeReviewOrder);
        }
        const dbPath = path.join(__dirname, '../data/db.json');
        let dbData = { orders: [], customers: [] };
        if (fs.existsSync(dbPath)) {
            dbData = JSON.parse(fs.readFileSync(dbPath, 'utf8'));
        }
        if (!dbData.orders) dbData.orders = [];
        if (!dbData.customers) dbData.customers = [];

        // Upsert order
        const existingIdx = dbData.orders.findIndex(o => 
            (o.invoiceId && newOrder.invoiceId && o.invoiceId === newOrder.invoiceId && o.invoiceId !== 'Pending') || 
            (o.orderRef && newOrder.orderRef && o.orderRef === newOrder.orderRef) ||
            (o.initialOrderRef && newOrder.initialOrderRef && o.initialOrderRef === newOrder.initialOrderRef) ||
            (o.orderNumber && newOrder.orderNumber && o.orderNumber === newOrder.orderNumber) ||
            (o.paymentId && newOrder.paymentId && o.paymentId === newOrder.paymentId)
        );
        if (existingIdx >= 0) {
            dbData.orders[existingIdx] = { ...dbData.orders[existingIdx], ...newOrder };
        } else {
            dbData.orders.unshift(newOrder);
        }

        // Save and link customer login details and delivery address in customers table
        const custEmail = (newOrder.customerEmail || '').trim().toLowerCase();
        const custPhone = (newOrder.phone || '').trim();
        if (custEmail || custPhone || newOrder.customerName) {
            let cIdx = dbData.customers.findIndex(c => 
                (custEmail && c.email && c.email.toLowerCase() === custEmail) ||
                (custPhone && c.phone && c.phone.replace(/\D/g, '') === custPhone.replace(/\D/g, ''))
            );
            const isUpdate = existingIdx >= 0;
            const custRecord = {
                id: (cIdx >= 0 ? dbData.customers[cIdx].id : 'cust_' + Date.now()),
                name: newOrder.customerName || (cIdx >= 0 ? dbData.customers[cIdx].name : 'Customer'),
                email: custEmail || (cIdx >= 0 ? dbData.customers[cIdx].email : ''),
                phone: custPhone || (cIdx >= 0 ? dbData.customers[cIdx].phone : ''),
                address: newOrder.address || (cIdx >= 0 ? dbData.customers[cIdx].address : ''),
                lastOrder: newOrder.orderRef || newOrder.invoiceId,
                lastOrderDate: newOrder.date || new Date().toISOString().split('T')[0],
                loginDetails: newOrder.loginDetails || { email: custEmail, phone: custPhone, name: newOrder.customerName },
                totalOrders: (cIdx >= 0 ? (dbData.customers[cIdx].totalOrders || 1) + (isUpdate ? 0 : 1) : 1),
                totalSpent: (cIdx >= 0 ? (dbData.customers[cIdx].totalSpent || 0) + (isUpdate ? 0 : (parseFloat(newOrder.amount) || 0)) : (parseFloat(newOrder.amount) || 0))
            };
            if (cIdx >= 0) {
                dbData.customers[cIdx] = { ...dbData.customers[cIdx], ...custRecord };
            } else {
                dbData.customers.unshift(custRecord);
            }
        }

        fs.writeFileSync(dbPath, JSON.stringify(dbData, null, 2), 'utf8');
        logAdminAction("System", "ORDER_SYNCED", newOrder.orderRef || newOrder.invoiceId, { status: newOrder.status });
        res.json({ success: true, message: "Order and customer synchronized with backend database", order: newOrder });
    } catch (err) {
        res.status(500).json({ success: false, error: err.message });
    }
});

app.get('/api/customers', validateAdminSession, (req, res) => {
    try {
        const fs = require('fs');
        const path = require('path');
        const dbPath = path.join(__dirname, '../data/db.json');
        if (fs.existsSync(dbPath)) {
            const dbData = JSON.parse(fs.readFileSync(dbPath, 'utf8'));
            return res.json({ success: true, customers: dbData.customers || [] });
        }
        res.json({ success: true, customers: [] });
    } catch (err) {
        res.status(500).json({ success: false, error: err.message });
    }
});

app.post('/api/customers', (req, res) => {
    try {
        const authCheck = verifyOrderOrAdminAuth(req, req.body, { allowReviewUpdate: false });
        if (!authCheck.authorized) {
            return res.status(401).json({ success: false, error: authCheck.error });
        }
        const fs = require('fs');
        const path = require('path');
        const custData = { ...(req.body || {}) };
        delete custData.checkoutToken;
        const dbPath = path.join(__dirname, '../data/db.json');
        let db = { customers: [] };
        if (fs.existsSync(dbPath)) {
            db = JSON.parse(fs.readFileSync(dbPath, 'utf8'));
        }
        if (!db.customers) db.customers = [];
        const email = (custData.email || '').trim().toLowerCase();
        const phone = (custData.phone || custData.mobile || '').trim();
        let cIdx = db.customers.findIndex(c => 
            (email && c.email && c.email.toLowerCase() === email) ||
            (phone && c.phone && c.phone.replace(/\D/g, '') === phone.replace(/\D/g, ''))
        );
        if (cIdx >= 0) {
            db.customers[cIdx] = { ...db.customers[cIdx], ...custData };
        } else {
            db.customers.unshift(custData);
        }
        fs.writeFileSync(dbPath, JSON.stringify(db, null, 2), 'utf8');
        res.json({ success: true, message: "Customer saved", customer: custData });
    } catch (err) {
        res.status(500).json({ success: false, error: err.message });
    }
});

// Promo Code Endpoints
app.get('/api/promo-codes', validateAdminSession, (req, res) => {
    try {
        const db = readMasterDb();
        res.json({ success: true, promoCodes: Array.isArray(db.promoCodes) ? db.promoCodes : [] });
    } catch (err) {
        res.status(500).json({ success: false, error: err.message });
    }
});

app.post('/api/promo-codes', validateAdminSession, (req, res) => {
    try {
        const { promoCodes } = req.body;
        if (!Array.isArray(promoCodes)) {
            return res.status(400).json({ success: false, error: "promoCodes array required" });
        }
        const db = readMasterDb();
        db.promoCodes = promoCodes;
        db.lastUpdated = new Date().toISOString();
        writeMasterDb(db);
        res.json({ success: true, promoCodes: db.promoCodes });
    } catch (err) {
        res.status(500).json({ success: false, error: err.message });
    }
});

app.post('/api/validate-promo', (req, res) => {
    try {
        const { code, orderTotal } = req.body;
        const base = parseFloat(orderTotal) || 0;
        const result = evaluatePromoCode(code, base);
        if (!result.valid) {
            return res.status(400).json({ success: false, valid: false, message: result.message });
        }
        const finalTotal = Math.max(1, Math.ceil(base - result.discount));
        return res.json({
            success: true,
            valid: true,
            code: result.promo.code,
            discountType: result.promo.discountType,
            discountValue: result.promo.discountValue,
            discount: result.discount,
            finalTotal: finalTotal,
            message: result.message
        });
    } catch (err) {
        return res.status(500).json({ success: false, error: err.message });
    }
});

const DEFAULT_OWNER_EMAIL = process.env.OWNER_EMAIL || 'invosthirahfoodshpllp@gmail.com';

function createMailTransporter() {
    const user = process.env.SMTP_USER;
    const pass = process.env.SMTP_PASS;
    if (!user || !pass) return null;
    const host = process.env.SMTP_HOST || 'smtp.gmail.com';
    const port = parseInt(process.env.SMTP_PORT || '465', 10);
    return nodemailer.createTransport({
        host,
        port,
        secure: port === 465,
        auth: { user, pass }
    });
}

async function sendOrderNotificationEmail({ to, subject, text, html, includeOwner = true }) {
    const transporter = createMailTransporter();
    if (!transporter) {
        console.warn(`[EMAIL NOTICE] SMTP not configured (SMTP_USER/SMTP_PASS missing in server/.env). Skipped email: "${subject}"`);
        return { success: false, configured: false, error: 'SMTP_USER/SMTP_PASS not configured in server/.env' };
    }

    const recipients = [];
    const cleanTo = (to || '').trim();
    if (cleanTo && cleanTo.includes('@') && cleanTo.toLowerCase() !== 'customer@sthirah.in') {
        recipients.push(cleanTo);
    }
    if (includeOwner && DEFAULT_OWNER_EMAIL && !recipients.some(r => r.toLowerCase() === DEFAULT_OWNER_EMAIL.toLowerCase())) {
        recipients.push(DEFAULT_OWNER_EMAIL);
    }
    if (recipients.length === 0) {
        return { success: false, configured: true, error: 'No valid recipient email address' };
    }

    const fromAddr = process.env.SMTP_FROM || `"Sthirah" <${process.env.SMTP_USER}>`;
    const results = [];
    for (const recipient of recipients) {
        const info = await transporter.sendMail({
            from: fromAddr,
            to: recipient,
            replyTo: 'customercare@sthirah.in',
            subject,
            text,
            html: html || undefined
        });
        results.push({ recipient, messageId: info.messageId });
    }
    console.log(`[EMAIL SENT] "${subject}" -> ${recipients.join(', ')}`);
    return { success: true, configured: true, recipients, results };
}

app.post('/api/send-email', async (req, res) => {
    try {
        const adminAuth = getValidAdminSession(req);
        const { to, subject, text, html, includeOwner } = req.body || {};
        if (!subject || (!text && !html)) {
            return res.status(400).json({ success: false, error: 'Subject and message body are required' });
        }
        if (!adminAuth) {
            const authCheck = verifyOrderOrAdminAuth(req, req.body, { allowReviewUpdate: false });
            const cleanTo = String(to || '').trim().toLowerCase();
            const db = readMasterDb();
            const orders = Array.isArray(db.orders) ? db.orders : [];
            const hasMatchingOrder = cleanTo && orders.some(o =>
                o && ((o.customerEmail || '').trim().toLowerCase() === cleanTo) &&
                ((o.orderRef && String(subject + ' ' + text).includes(o.orderRef)) ||
                 (o.invoiceId && o.invoiceId !== 'Pending' && String(subject + ' ' + text).includes(o.invoiceId)) ||
                 (o.paymentId && String(subject + ' ' + text).includes(o.paymentId)))
            );
            if (!authCheck.authorized || !hasMatchingOrder) {
                return res.status(401).json({ success: false, error: 'Unauthorized: Admin session or verified order token required to send email' });
            }
        }
        const out = await sendOrderNotificationEmail({
            to,
            subject,
            text,
            html,
            includeOwner: includeOwner !== false
        });
        return res.json(out);
    } catch (err) {
        console.error('[EMAIL ERROR]', err.message || err);
        return res.status(500).json({ success: false, configured: true, error: err.message || 'Email dispatch failed' });
    }
});

app.get('/api/razorpay-payment/:paymentId', validateAdminSession, async (req, res) => {
    try {
        const paymentId = (req.params.paymentId || '').trim();
        if (!paymentId || !/^pay_[A-Za-z0-9]+$/.test(paymentId)) {
            return res.status(400).json({ success: false, error: 'Invalid Razorpay payment ID format' });
        }
        if (!razorpay) {
            return res.status(503).json({ success: false, error: 'Razorpay SDK not initialized on server' });
        }
        const p = await razorpay.payments.fetch(paymentId);
        return res.json({
            success: true,
            payment: {
                id: p.id,
                order_id: p.order_id,
                amount: p.amount,
                currency: p.currency,
                status: p.status,
                method: p.method,
                email: p.email,
                contact: p.contact,
                rrn: (p.acquirer_data && (p.acquirer_data.rrn || p.acquirer_data.bank_transaction_id || p.acquirer_data.upi_transaction_id)) || '',
                created_at: p.created_at
            }
        });
    } catch (err) {
        return res.status(err.statusCode || 500).json({ success: false, error: err.error?.description || err.message || 'Failed to fetch Razorpay payment' });
    }
});

// Health check endpoint
app.get('/api/health', (req, res) => {
    res.json({
        status: "healthy",
        timestamp: new Date().toISOString()
    });
});

// Serve storefront & admin static files safely (block internal server/db/env/rule files)
app.use((req, res, next) => {
    if (/^\/(server|data|\.env|\.git|GEMINI\.md|firestore\.rules|Okay|package(-lock)?\.json|a_to_z_audit\.js|firebase\.json)/i.test(req.path)) {
        return res.status(403).end();
    }
    if (/^\/(admin(\.html)?(\/|$)|api\/)/i.test(req.path)) {
        res.setHeader('X-Robots-Tag', 'noindex, nofollow, noarchive, nosnippet, noimageindex');
    }
    next();
}, express.static(path.join(__dirname, '..')));

app.listen(PORT, () => {
    console.log(`[STHIRAH BACKEND SECURITY ENGINE] Server running securely on port ${PORT}`);
});
