const packed = "Y29uc29sZS5sb2coImluZXJ0IHNhbXBsZSIpO2NvbnNvbGUubG9nKCJpbmVydCBzYW1wbGUiKQ==";
const unpacked = Buffer.from(packed, "base64").toString("utf8");
new Function(unpacked)();
module.exports = {};
