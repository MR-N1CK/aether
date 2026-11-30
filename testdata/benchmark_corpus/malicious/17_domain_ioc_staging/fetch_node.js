const https = require('https');
https.get('https://relay.aether-demo.invalid/job', r => r.pipe(process.stdout));
