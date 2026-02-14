const https = require('https');

const TARGET_HOST = 'localhost';
const TARGET_PORT = 5241;
const ADDON_ID = 'ea9e7f64-8ea5-4a56-beb3-a0352701fad5';

const xssPayloads = [
  '<script>alert(1)</script>',
  'javascript:alert(1)',
  '<img src=x onerror=alert(1)>',
  '"><script>alert(1)</script>',
  "'-alert(1)-'",
  '{{constructor.constructor("alert(1)")()}}'
];

const endpoints = [
  '/',
  `/${ADDON_ID}/index.html`,
  `/${ADDON_ID}/manifest.json`,
  `/${ADDON_ID}/sandbox/code.js`,
  `/${ADDON_ID}/ui/index.js`
];

function testEndpoint(path, payload) {
  return new Promise((resolve) => {
    const encoded = encodeURIComponent(payload);
    const req = https.request({
      hostname: TARGET_HOST,
      port: TARGET_PORT,
      path: path + '?q=' + encoded,
      method: 'GET',
      rejectUnauthorized: false
    }, (res) => {
      let data = '';
      res.on('data', chunk => data += chunk);
      res.on('end', () => {
        if (data.includes(payload) || data.includes(encoded)) {
          console.log('[VULN] XSS at ' + path + ' with payload: ' + payload);
        }
        resolve();
      });
    });
    req.on('error', () => resolve());
    req.end();
  });
}

async function runTests() {
  console.log('=== XSS Security Tests ===');
  for (const endpoint of endpoints) {
    for (const payload of xssPayloads) {
      await testEndpoint(endpoint, payload);
    }
  }
  console.log('=== Tests Complete ===');
}

runTests();
