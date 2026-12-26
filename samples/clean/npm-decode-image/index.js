const fs = require("fs");

const ICON = "bm90IHJlYWxseSBhIHBpY3R1cmUsIGJ1dCBsb25nIGVub3VnaA==";
fs.writeFileSync("icon.png", Buffer.from(ICON, "base64"));

const getGlobal = new Function("return this");
module.exports = getGlobal();
