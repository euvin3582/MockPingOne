const http = require('http');
const url = require('url');
const crypto = require('crypto');

// Mock user database - add/modify users here
const MOCK_USERS = {
  default: {
    'pingone.saas.id': '131cd755-2068-4007-b773-c5ac678ccc66',
    'pingone.idp.id': 'MockLocalIDP',
    'pingone.subject.from.idp': 'LOCAL\\\\TestUser',
    'glempid': 'Test.User',
    'ApplicationName': 'CEP',
    'pingone.nameid.format': 'urn\\:oasis\\:names\\:tc\\:SAML\\:1.1\\:nameid-format\\:unspecified',
    'mail': 'test.user@acrometis.com',
    'ActionTag': 'Home',
    'SiteCode': 'CPC',
    'pingone.nameid.qualifier': '',
    'ClaimNumber': '',
    'pingone.assertion.id': '_' + crypto.randomBytes(16).toString('hex'),
    'sn': 'User',
    'pingone.subject': 'LOCAL\\\\TestUser',
    'givenname': 'Test',
    'pingone.authninstant': Date.now().toString(),
    'pingone.authn.context': 'urn\\:oasis\\:names\\:tc\\:SAML\\:2.0\\:ac\\:classes\\:Password'
  }
};

// Store tokens from the login page
const activeTokens = new Map();

const PORT = process.env.PORT || 9090;

const server = http.createServer((req, res) => {
  const parsedUrl = url.parse(req.url, true);
  // Strip /server.js prefix added by iisnode
  const path = parsedUrl.pathname.replace(/^\/server\.js/, '') || '/';

  // CORS headers
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Authorization, Content-Type, Cookie');

  if (req.method === 'OPTIONS') {
    res.writeHead(200);
    res.end();
    return;
  }

  // Login page - simulates PingOne login UI
  if (path === '/login' || path === '/') {
    const redirectUrl = parsedUrl.query.redirect || 'http://localhost:4200/#/sso';
    res.writeHead(200, { 'Content-Type': 'text/html' });
    res.end(getLoginPage(redirectUrl));
    return;
  }

  // Handle login form submission - generates tokenid and redirects
  if (path === '/authenticate' && req.method === 'POST') {
    let body = '';
    req.on('data', chunk => body += chunk);
    req.on('end', () => {
      const params = new URLSearchParams(body);
      const username = params.get('username');
      const redirectUrl = params.get('redirect') || 'http://localhost:4200/#/sso';

      // Generate a token
      const tokenId = crypto.randomBytes(16).toString('hex');
      const agentId = 'mock-agent-' + crypto.randomBytes(4).toString('hex');

      // Store the token with user info
      activeTokens.set(tokenId, {
        username: username,
        createdAt: Date.now()
      });

      // Redirect to the Angular app with tokenid and agentid
      let redirectTo;
      if (redirectUrl.includes('#')) {
        const separator = redirectUrl.includes('?') ? '&' : '?';
        redirectTo = `${redirectUrl}${separator}tokenid=${tokenId}&agentid=${agentId}`;
      } else {
        redirectTo = `${redirectUrl}/#/sso?tokenid=${tokenId}&agentid=${agentId}`;
      }

      console.log(`[AUTH] Redirecting to: ${redirectTo}`);
      res.writeHead(302, { 'Location': redirectTo });
      res.end();
    });
    return;
  }

  // TXS Token Exchange endpoint - mimics /sso/TXS/2.0/2/{tokenid}
  if (path.startsWith('/sso/TXS/2.0/2/')) {
    // Validate Basic auth header
    const authHeader = req.headers['authorization'];
    if (!authHeader || !authHeader.startsWith('Basic ')) {
      res.writeHead(401, { 'Content-Type': 'text/plain' });
      res.end('Unauthorized: Missing or invalid Authorization header');
      return;
    }

    // Extract token ID from URL
    const tokenId = path.replace('/sso/TXS/2.0/2/', '');

    if (!tokenId) {
      res.writeHead(400, { 'Content-Type': 'text/plain' });
      res.end('Bad Request: No token ID provided');
      return;
    }

    // Check if token exists (or just return default mock data)
    const tokenData = activeTokens.get(tokenId);
    const userData = { ...MOCK_USERS.default };

    // If we have a real token, customize the response
    if (tokenData) {
      userData['glempid'] = tokenData.username;
      userData['pingone.assertion.id'] = '_' + crypto.randomBytes(16).toString('hex');
      userData['pingone.authninstant'] = tokenData.createdAt.toString();
      activeTokens.delete(tokenId);
    }

    // Return the SAML attributes in PingOne's format (newline-delimited key=value)
    const response = Object.entries(userData)
      .map(([key, value]) => `${key}=${value}`)
      .join('\r\n');

    console.log(`[TXS] Token exchange for: ${tokenId}`);
    console.log(`[TXS] Returning user: ${userData['glempid']}`);

    res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end(response);
    return;
  }

  // Health check
  if (path === '/health') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ status: 'ok', activeTokens: activeTokens.size }));
    return;
  }

  // 404
  res.writeHead(404, { 'Content-Type': 'text/plain' });
  res.end('Not Found');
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

server.listen(PORT, () => {
  console.log(`Mock PingOne SSO Server running on port ${PORT}`);
});
