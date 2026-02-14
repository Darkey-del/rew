const https = require('https');

const TARGET_HOST = 'localhost';
const TARGET_PORT = 5241;

function makeRequest(method, path, data = null) {
  return new Promise((resolve, reject) => {
    const options = {
      hostname: TARGET_HOST,
      port: TARGET_PORT,
      path: path,
      method: method,
      rejectUnauthorized: false,
      headers: {
        'Content-Type': 'application/json'
      }
    };

    const req = https.request(options, (res) => {
      let body = '';
      res.on('data', chunk => body += chunk);
      res.on('end', () => {
        resolve({ status: res.statusCode, headers: res.headers, body: body });
      });
    });

    req.on('error', reject);
    if (data) req.write(JSON.stringify(data));
    req.end();
  });
}

async function testIDOR() {
  console.log('=== IDOR Tests ===\n');

  console.log('1. Test direct addon ID access (should work):');
  const addon1 = await makeRequest('GET', '/ea9e7f64-8ea5-4a56-beb3-a0352701fad5/manifest.json');
  console.log('   Status:', addon1.status);

  console.log('\n2. Test random addon ID (should fail/404):');
  const addon2 = await makeRequest('GET', '/random-invalid-id-12345/manifest.json');
  console.log('   Status:', addon2.status);

  console.log('\n3. Test with SQLi-like input:');
  const sqliPath = encodeURIComponent("ea9e7f64-8ea5-4a56-beb3-a0352701fad5' OR '1'='1") + '/manifest.json';
  const sqli = await makeRequest('GET', '/' + sqliPath);
  console.log('   Status:', sqli.status);

  console.log('\n4. Test with path traversal:');
  const traversal = await makeRequest('GET', '/..%2F..%2Fetc%2Fpasswd');
  console.log('   Status:', traversal.status);

  console.log('\n5. Test with null byte:');
  const nullbyte = await makeRequest('GET', '/' + encodeURIComponent('\0') + '/manifest.json');
  console.log('   Status:', nullbyte.status);

  console.log('\n6. Test POST without auth:');
  const postTest = await makeRequest('POST', '/api/data', { test: 'data' });
  console.log('   Status:', postTest.status, postTest.body.substring(0, 100));

  console.log('\n7. Test PUT without auth:');
  const putTest = await makeRequest('PUT', '/api/data', { test: 'data' });
  console.log('   Status:', putTest.status, putTest.body.substring(0, 100));

  console.log('\n8. Test DELETE without auth:');
  const deleteTest = await makeRequest('DELETE', '/api/data');
  console.log('   Status:', deleteTest.status);

  console.log('\n9. Test with extra headers:');
  const headerTest = await makeRequest('GET', '/');
  console.log('   CORS Headers:', headerTest.headers['access-control-allow-origin']);
  console.log('   COOP:', headerTest.headers['cross-origin-opener-policy']);
  console.log('   COEP:', headerTest.headers['cross-origin-embedder-policy']);

  console.log('\n=== IDOR Tests Complete ===');
}

testIDOR().catch(console.error);
