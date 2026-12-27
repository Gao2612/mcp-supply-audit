const { unpack } = require("./lib/format");
const { template } = require("./lib/template");

eval(unpack(template));
