#!/usr/bin/env node
// Usage: node set-password.js <owner-password> [<viewer-password>]
// Updates passwords baked into study-tracker.html

const fs = require('fs');
const path = require('path');

const newPw = process.argv[2];
const newViewerPw = process.argv[3];
if (!newPw) {
  console.log('Usage: node set-password.js <owner-password> [<viewer-password>]');
  console.log('Example: node set-password.js mysecret123');
  console.log('Example: node set-password.js mysecret123 guest-readonly');
  process.exit(1);
}
if (newPw.length < 4) {
  console.error('Error: owner password must be at least 4 characters.');
  process.exit(1);
}
if (newViewerPw !== undefined && newViewerPw.length < 4) {
  console.error('Error: viewer password must be at least 4 characters.');
  process.exit(1);
}

const file = path.join(__dirname, 'study-tracker.html');
if (!fs.existsSync(file)) {
  console.error('Error: study-tracker.html not found in', __dirname);
  process.exit(1);
}

let html = fs.readFileSync(file, 'utf8');
const before = html.match(/const PASSWORD_DEFAULT = "(.*)";/);
if (!before) {
  console.error('Error: could not find PASSWORD_DEFAULT in study-tracker.html');
  process.exit(1);
}

html = html.replace(/const PASSWORD_DEFAULT = ".*?";/, `const PASSWORD_DEFAULT = "${newPw}";`);

if (newViewerPw) {
  const beforeV = html.match(/const PASSWORD_VIEWER = "(.*)";/);
  if (!beforeV) {
    console.error('Error: could not find PASSWORD_VIEWER in study-tracker.html');
    process.exit(1);
  }
  html = html.replace(/const PASSWORD_VIEWER = ".*?";/, `const PASSWORD_VIEWER = "${newViewerPw}";`);
  console.log('Viewer password updated: "' + beforeV[1] + '" → "' + newViewerPw + '"');
}

fs.writeFileSync(file, html);
console.log('Owner password updated: "' + before[1] + '" → "' + newPw + '"');
console.log('Commit and deploy study-tracker.html for the change to take effect.');
