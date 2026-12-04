// tests/deploy-check/tls-probe.js: the deploy check's look at the connection
// Ferrowarden makes to Vaultwarden (scripts/ci-deploy-check.sh,
// check_vault_path). It runs in the setup image (Node with OpenSSL 3.5), on the
// stack's vault-internal network, where Ferrowarden is.
//
//   node tls-probe.js tls GROUP   TLS 1.3 to https://vaultwarden offering only
//                                 GROUP, verified against /ca/ca.crt for the
//                                 name vaultwarden; then GET /alive through it.
//                                 Prints "GROUP KEYTYPE STATUS".
//   node tls-probe.js ws GROUP    The same connection, then a websocket upgrade
//                                 of /notifications/anonymous-hub (Vaultwarden's
//                                 hub that needs no account). Prints
//                                 "GROUP KEYTYPE STATUS": 101 when it passed.
//   node tls-probe.js direct HOST Plain HTTP to HOST:8080 (Vaultwarden's own
//                                 port), for HOST vaultwarden (the name
//                                 Ferrowarden uses) and vaultwarden-app
//                                 (Vaultwarden's name on vaultwarden-backend):
//                                 prints "unreachable ..." when that fails, as
//                                 it must from this network.
//
// KEYTYPE is the certificate's key: the curve for ECDSA (secp384r1), else the
// key type (ml-dsa-87). It sends no credential and prints nothing secret. Exit
// code 0 when the probe itself ran, whatever it found: the check compares the
// output.
"use strict";
const crypto = require("crypto");
const fs = require("fs");
const http = require("http");
const tls = require("tls");

const [mode, group] = process.argv.slice(2);
const CRLF = "\r\n";

function done(line) {
    process.stdout.write(line + "\n");
    process.exit(0);
}

const requests = {
    tls: ["GET /alive HTTP/1.1", "Host: vaultwarden", "Connection: close", "", ""].join(CRLF),
    ws: [
        "GET /notifications/anonymous-hub?token=deploy-check HTTP/1.1",
        "Host: vaultwarden",
        "Connection: Upgrade",
        "Upgrade: websocket",
        "Sec-WebSocket-Version: 13",
        "Sec-WebSocket-Key: " + crypto.randomBytes(16).toString("base64"),
        "",
        "",
    ].join(CRLF),
};

function statusOf(text) {
    const m = /^HTTP\/1\.[01] (\d{3})/.exec(text);
    return m ? m[1] : "none";
}

if (mode === "tls" || mode === "ws") {
    const socket = tls.connect({
        host: "vaultwarden",
        port: 443,
        servername: "vaultwarden",
        ca: fs.readFileSync("/ca/ca.crt"),
        minVersion: "TLSv1.3",
        ecdhCurve: group,
        rejectUnauthorized: true,
    });
    socket.setTimeout(10000, () => done(`${group} timeout -`));
    socket.on("error", (e) => done(`${group} failed ${e.code || e.message}`));
    socket.on("secureConnect", () => {
        const key = socket.getPeerX509Certificate().publicKey;
        const keyType = key.asymmetricKeyType === "ec" ? key.asymmetricKeyDetails.namedCurve : key.asymmetricKeyType;
        let text = "";
        const report = () => done(`${group} ${keyType} ${statusOf(text)}`);
        socket.on("data", (d) => {
            text += d.toString("latin1");
            // A websocket stays open: its status line is all the probe needs.
            if (mode === "ws" && text.includes(CRLF + CRLF)) report();
        });
        socket.on("end", report);
        socket.write(requests[mode]);
    });
} else if (mode === "direct") {
    const req = http.get({ host: group, port: 8080, path: "/alive", timeout: 5000 }, (res) =>
        done(`reachable ${res.statusCode}`),
    );
    req.on("timeout", () => {
        req.destroy();
        done("unreachable timeout");
    });
    req.on("error", (e) => done(`unreachable ${e.code || e.message}`));
} else {
    process.stderr.write("usage: tls-probe.js tls GROUP | ws GROUP | direct HOST\n");
    process.exit(2);
}
