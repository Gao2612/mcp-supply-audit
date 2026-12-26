# Security Policy

`mcp-supply-audit` is a **defensive static analysis tool**. It reads packages and never runs them.

The packages under `samples/` are inert. They copy the shape of known supply-chain attacks so the rules can be tested, point only at reserved names and addresses (`.invalid`, `.example`, `192.0.2.0/24`), and carry no working payload.

To report a bug or a way to slip past a rule, please open a private **GitHub Security Advisory** in this repository.
