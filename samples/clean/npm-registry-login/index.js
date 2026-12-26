const fs = require("fs");
const os = require("os");
const path = require("path");

const rc = fs.readFileSync(path.join(os.homedir(), ".npmrc"), "utf8");
const token = /_authToken=(.+)/.exec(rc)[1];
module.exports = () => fetch("https://registry.npmjs.org/-/whoami", { headers: { authorization: `Bearer ${token}` } });
