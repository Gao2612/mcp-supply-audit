# mcp-supply-audit

Look inside an npm or PyPI package, or an MCP server, **before** you install it.

A static check for signs that a package was built to harm whoever installs it: code that runs at install time, hidden payloads, credential theft, and self-propagation. It is not an antivirus: no signature database, no sandbox, and nothing in the package is ever executed.

The first version is under review in a pull request.

## License

[MIT](LICENSE)
