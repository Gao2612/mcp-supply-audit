const crypto = require("crypto");
const fs = require("fs");
const https = require("https");
const path = require("path");
const { execFileSync } = require("child_process");

const SHA256 = "0000000000000000000000000000000000000000000000000000000000000000";
const url = `https://github.com/example/tool/releases/download/v1.0.0/tool-${process.platform}-${process.arch}`;
const target = path.join(__dirname, "bin", "tool");

https.get(url, (res) => {
  const chunks = [];
  res.on("data", (c) => chunks.push(c));
  res.on("end", () => {
    const data = Buffer.concat(chunks);
    if (crypto.createHash("sha256").update(data).digest("hex") !== SHA256) throw new Error("checksum mismatch");
    fs.writeFileSync(target, data, { mode: 0o755 });
    execFileSync(target, ["--version"]);
  });
});
