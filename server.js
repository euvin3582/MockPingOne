const http = require('http');
const url = require('url');
const crypto = require('crypto');
const fs = require('fs');
const pathModule = require('path');

// --- Logging ---
const logsDir = pathModule.join(__dirname, 'logs');
if (!fs.existsSync(logsDir)) {
  fs.mkdirSync(logsDir, { recursive: true });
}

function getLogFileName() {
  const now = new Date();
  return `${now.getFullYear()}-${String(now.getMonth() + 1).padStart(2, '0')}-${String(now.getDate()).padStart(2, '0')}.log`;
}

function log(level, message) {
  const timestamp = new Date().toISOString();
  const entry = `[${timestamp}] [${level}] ${message}\n`;
  try {
    fs.appendFileSync(pathModule.join(logsDir, getLogFileName()), entry);
  } catch (e) {
    // Fallback to stdout if file write fails
    process.stdout.write(entry);
  }
}

function logInfo(message) { log('INFO', message); }
function logError(message) { log('ERROR', message); }

// --- Load .env file ---
const envPath = pathModule.join(__dirname, '.env');
if (fs.existsSync(envPath)) {
  const lines = fs.readFileSync(envPath, 'utf8').split('\n');
  for (let i = 0; i < lines.length; i++) {
    const trimmed = lines[i].trim();
    if (trimmed && !trimmed.startsWith('#')) {
      const eqIndex = trimmed.indexOf('=');
      if (eqIndex > 0) {
        const key = trimmed.substring(0, eqIndex).trim();
        const value = trimmed.substring(eqIndex + 1).trim();
        // Don't override existing env vars (e.g., PORT set by iisnode)
        if (!process.env[key]) {
          process.env[key] = value;
        }
      }
    }
  }
  logInfo('Loaded .env file');
} else {
  logInfo('No .env file found, using defaults');
}

const REDIRECT_URL = process.env.REDIRECT_URL || 'http://localhost:4200/#/sso';
const SAAS_ID = process.env.SAAS_ID || '';
const IDP_ID = process.env.IDP_ID || 'MockLocalIDP';
const APPLICATION_NAME = process.env.APPLICATION_NAME || 'CEP';
const MAIL_DOMAIN = process.env.MAIL_DOMAIN || 'example.com';
const ACTION_TAG = process.env.ACTION_TAG || 'Home';
const SITE_CODE = process.env.SITE_CODE || '';

// Build mock user data from env + login input
function buildUserData(username) {
  const parts = username.split('.');
  const givenname = parts[0] || username;
  const sn = parts.length > 1 ? parts.slice(1).join('.') : '';

  return {
    'pingone.saas.id': SAAS_ID,
    'pingone.idp.id': IDP_ID,
    'pingone.subject.from.idp': `LOCAL\\\\${username}`,
    'glempid': username,
    'ApplicationName': APPLICATION_NAME,
    'pingone.nameid.format': 'urn\\:oasis\\:names\\:tc\\:SAML\\:1.1\\:nameid-format\\:unspecified',
    'mail': `${username.toLowerCase()}@${MAIL_DOMAIN}`,
    'ActionTag': ACTION_TAG,
    'SiteCode': SITE_CODE,
    'pingone.nameid.qualifier': '',
    'ClaimNumber': '',
    'pingone.assertion.id': '_' + crypto.randomBytes(16).toString('hex'),
    'sn': sn,
    'pingone.subject': `LOCAL\\\\${username}`,
    'givenname': givenname,
    'pingone.authninstant': Date.now().toString(),
    'pingone.authn.context': 'urn\\:oasis\\:names\\:tc\\:SAML\\:2.0\\:ac\\:classes\\:Password'
  };
}

// Store tokens from the login page
const activeTokens = new Map();

// --- Global error handlers ---
process.on('uncaughtException', (err) => {
  logError(`Uncaught exception: ${err.message}`);
  logError(err.stack || '');
});

process.on('unhandledRejection', (reason) => {
  logError(`Unhandled rejection: ${reason}`);
});

// --- HTTP Server ---
const server = http.createServer((req, res) => {
  const parsedUrl = url.parse(req.url, true);
  // Strip /server.js prefix added by iisnode
  const reqPath = parsedUrl.pathname.replace(/^\/server\.js/, '') || '/';

  // CORS headers
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Authorization, Content-Type, Cookie');

  if (req.method === 'OPTIONS') {
    res.writeHead(200);
    res.end();
    return;
  }

  try {
    // Login page - simulates PingOne login UI
    if (reqPath === '/login' || reqPath === '/') {
      const redirectUrl = parsedUrl.query.redirect || REDIRECT_URL;
      logInfo(`Login page requested, redirect target configured`);
      res.writeHead(200, { 'Content-Type': 'text/html' });
      res.end(getLoginPage(redirectUrl));
      return;
    }

    // Handle login form submission - generates tokenid and redirects
    if (reqPath === '/authenticate' && req.method === 'POST') {
      let body = '';
      req.on('data', chunk => body += chunk);
      req.on('end', () => {
        try {
          const params = new URLSearchParams(body);
          const username = params.get('username');
          const redirectUrl = params.get('redirect') || REDIRECT_URL;

          // Generate a token
          const tokenId = crypto.randomBytes(16).toString('hex');
          const agentId = 'mock-agent-' + crypto.randomBytes(4).toString('hex');

          // Store the token with user info
          activeTokens.set(tokenId, {
            username: username,
            createdAt: Date.now()
          });

          // Redirect to the app with tokenid and agentid
          // REDIRECT_URL supports {tokenid} and {agentid} placeholders
          // If no placeholders found, appends as query params
          let redirectTo;
          if (redirectUrl.includes('{tokenid}') || redirectUrl.includes('{agentid}')) {
            redirectTo = redirectUrl
              .replace('{tokenid}', tokenId)
              .replace('{agentid}', agentId);
          } else if (redirectUrl.includes('?')) {
            redirectTo = `${redirectUrl}&tokenid=${tokenId}&agentid=${agentId}`;
          } else {
            redirectTo = `${redirectUrl}?tokenid=${tokenId}&agentid=${agentId}`;
          }

          logInfo(`Authentication successful for user: ${username}`);
          res.writeHead(302, { 'Location': redirectTo });
          res.end();
        } catch (err) {
          logError(`Error in /authenticate: ${err.message}`);
          res.writeHead(500, { 'Content-Type': 'text/plain' });
          res.end('Internal Server Error');
        }
      });
      req.on('error', (err) => {
        logError(`Request error in /authenticate: ${err.message}`);
      });
      return;
    }

    // TXS Token Exchange endpoint - mimics /sso/TXS/2.0/2/{tokenid}
    if (reqPath.startsWith('/sso/TXS/2.0/2/')) {
      // Validate Basic auth header exists (do not log its value)
      const authHeader = req.headers['authorization'];
      if (!authHeader || !authHeader.startsWith('Basic ')) {
        logError('TXS request missing authorization header');
        res.writeHead(401, { 'Content-Type': 'text/plain' });
        res.end('Unauthorized: Missing or invalid Authorization header');
        return;
      }

      // Extract token ID from URL
      const tokenId = reqPath.replace('/sso/TXS/2.0/2/', '');

      if (!tokenId) {
        logError('TXS request with empty token ID');
        res.writeHead(400, { 'Content-Type': 'text/plain' });
        res.end('Bad Request: No token ID provided');
        return;
      }

      // Check if token exists
      const tokenData = activeTokens.get(tokenId);
      let userData;

      if (tokenData) {
        userData = buildUserData(tokenData.username);
        userData['pingone.authninstant'] = tokenData.createdAt.toString();
        activeTokens.delete(tokenId);
        logInfo(`TXS token exchange successful for user: ${tokenData.username}`);
      } else {
        userData = buildUserData('Unknown.User');
        logInfo(`TXS token exchange with unknown token, returning default user`);
      }

      // Return the SAML attributes in PingOne's format (newline-delimited key=value)
      const response = Object.entries(userData)
        .map(([key, value]) => `${key}=${value}`)
        .join('\r\n');

      res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end(response);
      return;
    }

    // Health check
    if (reqPath === '/health') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ status: 'ok', activeTokens: activeTokens.size }));
      return;
    }

    // 404
    logInfo(`404 - Path not found: ${reqPath}`);
    res.writeHead(404, { 'Content-Type': 'text/plain' });
    res.end('Not Found');

  } catch (err) {
    logError(`Unhandled error processing ${req.method} ${reqPath}: ${err.message}`);
    logError(err.stack || '');
    res.writeHead(500, { 'Content-Type': 'text/plain' });
    res.end('Internal Server Error');
  }
});

function getLoginPage(redirectUrl) {
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>Mock PingOne Login</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; background: #f5f5f5; display: flex; justify-content: center; align-items: center; min-height: 100vh; margin: 0; }
    .login-box { background: white; padding: 40px; border-radius: 8px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); width: 360px; }
    .login-box h1 { margin: 0 0 8px; font-size: 24px; color: #333; }
    .login-box p { color: #666; margin: 0 0 24px; font-size: 14px; }
    .login-box label { display: block; margin-bottom: 4px; font-size: 14px; color: #333; font-weight: 500; }
    .login-box input { width: 100%; padding: 10px 12px; border: 1px solid #ddd; border-radius: 4px; font-size: 14px; margin-bottom: 16px; box-sizing: border-box; }
    .login-box button { width: 100%; padding: 12px; background: #2962ff; color: white; border: none; border-radius: 4px; font-size: 16px; cursor: pointer; }
    .login-box button:hover { background: #1e4fcc; }
    .badge { display: inline-block; background: #ff6b35; color: white; padding: 2px 8px; border-radius: 4px; font-size: 11px; margin-bottom: 16px; }
  </style>
</head>
<body>
  <div class="login-box">
    <span class="badge">MOCK</span>
    <h1>PingOne Sign On</h1>
    <p>Local development mock - enter any username to authenticate</p>
    <form method="POST" action="/server.js/authenticate">
      <input type="hidden" name="redirect" value="${redirectUrl}" />
      <label for="username">Username (glempid)</label>
      <input type="text" id="username" name="username" placeholder="Enter username" required />
      <label for="password">Password (ignored)</label>
      <input type="password" id="password" name="password" placeholder="Enter password" />
      <button type="submit">Sign On</button>
    </form>
  </div>
</body>
</html>`;
}

server.listen(process.env.PORT, () => {
  logInfo(`Server started on port/pipe: ${process.env.PORT}`);
  logInfo(`Redirect URL: ${REDIRECT_URL}`);
});
