// Keep Promptfoo's viewer local and read-only: it listens on 127.0.0.1 (or on a closed container network), answers
// only its own address, never allows other origins, and accepts no writes.
const http = require("node:http");
const net = require("node:net");
const bind = process.env.PG_SERVICE_HOST || "127.0.0.1";
const listen = net.Server.prototype.listen;
net.Server.prototype.listen = function (...args) {
  if (typeof args[0] === "number" || /^\d+$/.test(String(args[0]))) {
    const callback = args.find((a) => typeof a === "function");
    return listen.call(this, { port: Number(args[0]), host: bind }, callback);
  }
  if (args[0] && typeof args[0] === "object" && "port" in args[0]) args[0] = { ...args[0], host: bind };
  return listen.apply(this, args);
};
const hosts = new Set(["127.0.0.1:15500", "localhost:15500"]);
const trusted = (req) =>
  hosts.has(req.headers.host) &&
  (!req.headers.origin || hosts.has(req.headers.origin.replace(/^http:\/\//, ""))) &&
  !(["cross-site", "same-site"].includes(req.headers["sec-fetch-site"]) && req.headers["sec-fetch-mode"] !== "navigate");
const emit = http.Server.prototype.emit;
http.Server.prototype.emit = function (event, req, res, ...rest) {
  if (event === "upgrade" && !trusted(req)) { res.destroy(); return true; }
  if (event === "request") {
    // The page gets its results over this connection. Promptfoo's server only sends on it and listens to nothing.
    const live = req.method === "POST" && /^\/socket\.io\//.test(req.url);
    if (!trusted(req) || !(live || ["GET", "HEAD"].includes(req.method))) {
      res.writeHead(403, { "Content-Type": "text/plain" });
      res.end("This viewer is local and read-only. Start runs from Proving Ground.");
      return true;
    }
    const setHeader = res.setHeader;
    res.setHeader = function (name, value) {
      return /^access-control-/i.test(name) ? this : setHeader.call(this, name, value);
    };
  }
  return emit.call(this, event, req, res, ...rest);
};
