# Samples

Small packages that the self-test audits (`npm run self-test`).

- `report/` copies the shape of real supply-chain attacks. Each one must be reported.
- `clean/` does ordinary things that look similar. None of them may lose a point.

All of them are inert. Hosts are reserved names (`.invalid`, `.example`), addresses come from the documentation range `192.0.2.0/24`, and every encoded payload decodes to a line that prints `inert sample`.

`expected.json` lists, for each sample, the rules that must fire and the level they must reach. A rule that fires above notice level and is not listed there fails the test.
