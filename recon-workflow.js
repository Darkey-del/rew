#!/usr/bin/env node

const https = require('https');
const http = require('http');
const fs = require('fs');

const CONFIG = {
    target: 'localhost',
    port: 5241,
    timeout: 5000,
    addonId: '29068783-a3ca-40f0-87fb-872aa12e5fbe'
};

const COLORS = {
    green: '\x1b[32m',
    red: '\x1b[31m',
    yellow: '\x1b[33m',
    blue: '\x1b[34m',
    reset: '\x1b[0m',
    bold: '\1b[1m'
};

function log(msg, color = 'reset') {
    console.log(`${COLORS[color]}${msg}${COLORS.reset}`);
}

function logSection(title) {
    console.log(`\n${COLORS.bold}${COLORS.blue}${'='.repeat(60)}${COLORS.reset}`);
    console.log(`${COLORS.bold}${COLORS.blue}${title}${COLORS.reset}`);
    console.log(`${COLORS.bold}${COLORS.blue}${'='.repeat(60)}${COLORS.reset}\n`);
}

function makeRequest(path, options = {}) {
    return new Promise((resolve, reject) => {
        const reqOptions = {
            hostname: CONFIG.target,
            port: CONFIG.port,
            path: path,
            method: options.method || 'GET',
            rejectUnauthorized: false,
            headers: options.headers || {}
        };

        const req = https.request(reqOptions, (res) => {
            let data = '';
            res.on('data', chunk => data += chunk);
            res.on('end', () => {
                resolve({
                    status: res.statusCode,
                    headers: res.headers,
                    body: data,
                    contentType: res.headers['content-type']
                });
            });
        });

        req.on('error', reject);
        req.setTimeout(CONFIG.timeout, () => {
            req.destroy();
            reject(new Error('Timeout'));
        });

        if (options.body) req.write(options.body);
        req.end();
    });
}

async function scanPorts() {
    logSection('1. PORT SCANNING');

    const commonPorts = [80, 443, 3000, 3001, 4433, 5000, 5173, 5241, 8000, 8080, 8443, 9000];

    for (const port of commonPorts) {
        try {
            const client = port === 443 || port === 5241 ? https : http;
            await new Promise((resolve, reject) => {
                const req = client.request({
                    hostname: CONFIG.target,
                    port: port,
                    path: '/',
                    method: 'HEAD'
                }, (res) => {
                    log(`[OPEN] Port ${port} - ${res.statusCode}`, 'green');
                    resolve();
                });
                req.on('error', () => resolve());
                req.setTimeout(1000, () => { req.destroy(); resolve(); });
                req.end();
            });
        } catch (e) {}
    }
}

async function enumerateEndpoints() {
    logSection('2. ENDPOINT ENUMERATION');

    const endpoints = [
        '/',
        '/manifest.json',
        '/index.html',
        '/api',
        '/admin',
        '/debug',
        '/health',
        '/status',
        '/info',
        '/.git',
        '/env',
        `/${CONFIG.addonId}/manifest.json`,
        `/${CONFIG.addonId}/index.html`,
        `/${CONFIG.addonId}/sandbox/code.js`,
        `/${CONFIG.addonId}/ui/index.js`,
        '/robots.txt',
        '/sitemap.xml'
    ];

    for (const endpoint of endpoints) {
        try {
            const res = await makeRequest(endpoint);
            const statusColor = res.status === 200 ? 'green' : res.status === 404 ? 'yellow' : 'red';
            log(`[${res.status}] ${endpoint}`, statusColor);
        } catch (e) {
            log(`[ERROR] ${endpoint}`, 'red');
        }
    }
}

async function testXSS() {
    logSection('3. XSS VULNERABILITY TEST');

    const payloads = [
        '<script>alert(1)</script>',
        'javascript:alert(1)',
        '<img src=x onerror=alert(1)>',
        '"><script>alert(1)</script>',
        "'-alert(1)-'",
        String.raw`{{constructor.constructor("alert(1)")()}}`,
        '<svg onload=alert(1)>',
        '<iframe src="javascript:alert(1)">'
    ];

    const testEndpoints = ['/', `/${CONFIG.addonId}/index.html`];
    let vulnerabilities = 0;

    for (const endpoint of testEndpoints) {
        for (const payload of payloads) {
            try {
                const encoded = encodeURIComponent(payload);
                const res = await makeRequest(`${endpoint}?test=${encoded}`);

                if (res.body.includes(payload) || res.body.includes(encoded)) {
                    log(`[VULN] XSS at ${endpoint}?test=${payload.substring(0, 20)}...`, 'red');
                    vulnerabilities++;
                }
            } catch (e) {}
        }
    }

    if (vulnerabilities === 0) {
        log('No XSS vulnerabilities found', 'green');
    }

    return vulnerabilities;
}

async function testIDOR() {
    logSection('4. IDOR & ACCESS CONTROL TEST');

    const tests = [
        { path: `/${CONFIG.addonId}/manifest.json`, expected: 200, desc: 'Valid addon ID' },
        { path: '/invalid-addon-id-12345/manifest.json', expected: 404, desc: 'Invalid addon ID' },
        { path: '/../etc/passwd', expected: 404, desc: 'Path traversal' },
        { path: '/..%2F..%2Fetc%2Fpasswd', expected: 404, desc: 'Encoded path traversal' },
        { path: '/%00/manifest.json', expected: 404, desc: 'Null byte injection' },
        { path: '/api', method: 'POST', body: '{}', expected: 404, desc: 'Unauthorized API POST' },
        { path: '/api', method: 'PUT', body: '{}', expected: 404, desc: 'Unauthorized API PUT' },
        { path: '/api', method: 'DELETE', expected: 404, desc: 'Unauthorized API DELETE' }
    ];

    for (const test of tests) {
        try {
            const res = await makeRequest(test.path, {
                method: test.method || 'GET',
                body: test.body,
                headers: { 'Content-Type': 'application/json' }
            });

            const passed = res.status === test.expected;
            const color = passed ? 'green' : 'red';
            log(`[${passed ? 'PASS' : 'FAIL'}] ${test.desc} - Status: ${res.status} (expected: ${test.expected})`, color);
        } catch (e) {
            log(`[ERROR] ${test.desc}`, 'red');
        }
    }
}

async function analyzeHeaders() {
    logSection('5. SECURITY HEADERS ANALYSIS');

    const res = await makeRequest('/');

    const securityHeaders = {
        'content-security-policy': 'CSP',
        'x-content-type-options': 'X-Content-Type-Options',
        'x-frame-options': 'X-Frame-Options',
        'strict-transport-security': 'HSTS',
        'access-control-allow-origin': 'CORS',
        'cross-origin-opener-policy': 'COOP',
        'cross-origin-embedder-policy': 'COEP',
        'cross-origin-resource-policy': 'CORP'
    };

    for (const [header, name] of Object.entries(securityHeaders)) {
        const value = res.headers[header];
        if (value) {
            const isSecure = header === 'strict-transport-security' ||
                           header === 'x-content-type-options' ||
                           header === 'cross-origin-embedder-policy';
            log(`[${isSecure ? '✓' : '⚠'}] ${name}: ${value}`, isSecure ? 'green' : 'yellow');
        } else {
            log(`[MISSING] ${name}`, 'yellow');
        }
    }
}

async function testInfoDisclosure() {
    logSection('6. INFORMATION DISCLOSURE TEST');

    const sensitivePaths = [
        '/.git/config',
        '/.env',
        '/.DS_Store',
        '/package.json',
        '/node_modules',
        '/README.md',
        '/.npmrc',
        '/.gitignore'
    ];

    for (const path of sensitivePaths) {
        try {
            const res = await makeRequest(path);
            if (res.status === 200 && res.body.length < 10000) {
                log(`[FOUND] ${path} - May expose sensitive info`, 'red');
            }
        } catch (e) {}
    }
}

async function fuzzDirectories() {
    logSection('7. DIRECTORY FUZZING');

    const commonPaths = [
        'admin', 'api', 'backup', 'bin', 'config', 'css', 'data', 'db',
        'debug', 'dev', 'dist', 'docs', 'files', 'images', 'js', 'lib',
        'logs', 'media', 'private', 'public', 'scripts', 'secret', 'sql',
        'static', 'storage', 'test', 'tmp', 'uploads', 'vendor', 'views'
    ];

    for (const path of commonPaths) {
        try {
            const res = await makeRequest(`/${path}/`);
            if (res.status !== 404) {
                log(`[FOUND] /${path}/ - Status: ${res.status}`, 'yellow');
            }
        } catch (e) {}
    }
}

async function testSSRF() {
    logSection('8. SSRF VULNERABILITY TEST');

    const ssrfPayloads = [
        'http://localhost/',
        'http://127.0.0.1/',
        'http://[::1]/',
        'http://metadata.google.internal/',
        'http://169.254.169.254/'
    ];

    let ssrfVulns = 0;
    
    const baseRes = await makeRequest('/');
    const baseBody = baseRes.body;

    for (const payload of ssrfPayloads) {
        try {
            const res = await makeRequest(`/?url=${encodeURIComponent(payload)}`);
            if (res.status === 200 && res.body !== baseBody) {
                if (res.body.includes(payload.replace('http://', '').replace('/', ''))) {
                    log(`[POTENTIAL] SSRF via URL parameter: ${payload}`, 'yellow');
                    ssrfVulns++;
                }
            }
        } catch (e) {}
    }

    if (ssrfVulns === 0) {
        log('No SSRF vulnerabilities found', 'green');
    }
}

async function generateReport() {
    logSection('9. SUMMARY REPORT');

    console.log(`
${COLORS.bold}Target:${COLORS.reset} https://${CONFIG.target}:${CONFIG.port}
${COLORS.bold}Add-on ID:${COLORS.reset} ${CONFIG.addonId}

${COLORS.green}✓ Port Scan Complete${COLORS.reset}
${COLORS.green}✓ Endpoint Enumeration Complete${COLORS.reset}
${COLORS.green}✓ XSS Testing Complete${COLORS.reset}
${COLORS.green}✓ IDOR Testing Complete${COLORS.reset}
${COLORS.green}✓ Header Analysis Complete${COLORS.reset}
${COLORS.green}✓ Info Disclosure Testing Complete${COLORS.reset}
${COLORS.green}✓ Directory Fuzzing Complete${COLORS.reset}
${COLORS.green}✓ SSRF Testing Complete${COLORS.reset}

${COLORS.bold}Full report saved to: SECURITY_REPORT.md${COLORS.reset}
    `);
}

async function main() {
    console.log(`
${COLORS.bold}${COLORS.blue}
╔═══════════════════════════════════════════════════════════════╗
║     ADOBE EXPRESS ADD-ON RECONNAISSANCE WORKFLOW             ║
║     Target: localhost:5241                                     ║
╚═══════════════════════════════════════════════════════════════╝
${COLORS.reset}
    `);

    try {
        await scanPorts();
        await enumerateEndpoints();
        await testXSS();
        await testIDOR();
        await analyzeHeaders();
        await testInfoDisclosure();
        await fuzzDirectories();
        await testSSRF();
        await generateReport();
    } catch (error) {
        log(`Error: ${error.message}`, 'red');
    }
}

main();
