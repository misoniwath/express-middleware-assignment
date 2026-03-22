const express = require("express");
const cors = require("cors");
const rateLimit = require("express-rate-limit");
const basicAuth = require("basic-auth");

const app = express();
const PORT = process.env.PORT || 4000;

const BEARER_TOKEN = process.env.BEARER_TOKEN || "energy-secret-2026";
const BASIC_USER = process.env.BASIC_USER || "energyadmin";
const BASIC_PASS = process.env.BASIC_PASS || "securepass";
const CORS_ORIGIN = process.env.CORS_ORIGIN || "http://localhost:3000";

const oilPrices = {
  market: "Global Energy Exchange",
  last_updated: "2026-03-15T12:55:00Z",
  currency: "USD",
  data: [
    {
      symbol: "WTI",
      name: "West Texas Intermediate",
      price: 78.45,
      change: 0.12,
    },
    {
      symbol: "BRENT",
      name: "Brent Crude",
      price: 82.3,
      change: -0.05,
    },
    {
      symbol: "NAT_GAS",
      name: "Natural Gas",
      price: 2.15,
      change: 0.02,
    },
  ],
};

app.set("trust proxy", true);

// 1) IP Filtering
app.use((req, res, next) => {
  const ip = req.ip;
  const allowed =
    ip === "127.0.0.1" || ip === "::1" || ip === "::ffff:127.0.0.1";

  if (!allowed) {
    return res.status(403).json({ error: "Forbidden: IP not allowed" });
  }

  return next();
});

// 2) CORS
app.use(
  cors({
    origin: CORS_ORIGIN,
    methods: ["GET"],
    optionsSuccessStatus: 200,
  }),
);

// 3) Rate Limiting
const limiter = rateLimit({
  windowMs: 60 * 1000,
  max: 10,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: "Too many requests, please try again later." },
});
app.use(limiter);

// Bearer Token Auth Middleware (for API)
const requireBearerToken = (req, res, next) => {
  const header = req.headers.authorization || "";
  const [type, token] = header.split(" ");

  if (type !== "Bearer" || token !== BEARER_TOKEN) {
    return res
      .status(401)
      .json({ error: "Unauthorized: Invalid Bearer Token" });
  }

  return next();
};

// Basic Auth Middleware (for Dashboard)
const requireBasicAuth = (req, res, next) => {
  const credentials = basicAuth(req);

  if (
    !credentials ||
    credentials.name !== BASIC_USER ||
    credentials.pass !== BASIC_PASS
  ) {
    res.set("WWW-Authenticate", 'Basic realm="Energy Dashboard"');
    return res.status(401).send("Authentication required");
  }

  return next();
};

// Routes
app.get("/api/oil-prices", requireBearerToken, (req, res) => {
  res.json(oilPrices);
});

app.get("/dashboard", requireBasicAuth, (req, res) => {
  const rows = oilPrices.data
    .map(
      (item) => `
        <tr>
          <td>${item.symbol}</td>
          <td>${item.name}</td>
          <td>${item.price}</td>
          <td>${item.change}</td>
        </tr>`,
    )
    .join("");

  res.send(`
    <!DOCTYPE html>
    <html lang="en">
      <head>
        <meta charset="UTF-8" />
        <meta name="viewport" content="width=device-width, initial-scale=1.0" />
        <title>Energy Dashboard</title>
        <style>
          body { font-family: Arial, sans-serif; margin: 40px; }
          h1 { margin-bottom: 10px; }
          table { border-collapse: collapse; width: 100%; }
          th, td { border: 1px solid #ddd; padding: 8px; text-align: left; }
          th { background: #f4f4f4; }
        </style>
      </head>
      <body>
        <h1>Energy Prices</h1>
        <p><strong>Market:</strong> ${oilPrices.market}</p>
        <p><strong>Last Updated:</strong> ${oilPrices.last_updated}</p>
        <p><strong>Currency:</strong> ${oilPrices.currency}</p>
        <table>
          <thead>
            <tr>
              <th>Symbol</th>
              <th>Name</th>
              <th>Price</th>
              <th>Change</th>
            </tr>
          </thead>
          <tbody>
            ${rows}
          </tbody>
        </table>
      </body>
    </html>
  `);
});

app.get("/logout", (req, res) => {
  res.set("WWW-Authenticate", 'Basic realm="Logged Out"');
  res.status(401).send(`
    <!DOCTYPE html>
    <html lang="en">
      <head>
        <meta charset="UTF-8" />
        <meta name="viewport" content="width=device-width, initial-scale=1.0" />
        <title>Logged Out</title>
      </head>
      <body>
        <h1>Logged Out</h1>
        <p>You have been logged out of the dashboard.</p>
      </body>
    </html>
  `);
});

app.listen(PORT, () => {
  console.log(`Server running on http://localhost:${PORT}`);
});
