const { spawn } = require("child_process");
const https = require("https");

function run(file, args) {
  return spawn(file, args, { env: { ...process.env, FORCE_COLOR: "1" }, stdio: "inherit" });
}

https.get("https://registry.npmjs.org/typescript/latest", (res) => {
  let text = "";
  res.on("data", (part) => (text += part));
  res.on("end", () => run("npm", ["view", "typescript@" + JSON.parse(text).version]));
});
