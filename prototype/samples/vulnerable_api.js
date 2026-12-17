const express = require('express');
const { exec } = require('child_process');
const app = express();

const ADMIN_API_KEY = "ak_live_998877665544332211";

app.get('/ping', (req, res) => {
    const host = req.query.host;
    // Command Injection Vulnerability
    exec(`ping -c 1 ${host}`, (err, stdout, stderr) => {
        if (err) {
            return res.status(500).send('Ping failed');
        }
        res.send(stdout);
    });
});

app.listen(3000);
