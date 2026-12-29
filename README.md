<p align="center">
  <img src="src/images/logo.png" alt="detection.studio logo" width="120" height="120">
</p>

<h1 align="center">detection.studio</h1>

<p align="center">
  <a href="https://opensource.org/licenses/MIT"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="MIT License" /></a>
  <a href="https://vuejs.org/"><img src="https://img.shields.io/badge/Built%20with-Vue%203-42b883" alt="Built with Vue3" /></a>
  <a href="https://pyodide.org/"><img src="https://img.shields.io/badge/Powered%20by-Pyodide-3775A9" alt="Powered by Pyodide" /></a>
  <a href="https://detection.studio"><img src="https://img.shields.io/badge/Visit-Website-7977FE" alt="Visit Website" /></a>
  <a href="https://github.com/northsh/detection.studio/actions/workflows/deploy.yml"><img src="https://img.shields.io/github/actions/workflow/status/northsh/detection.studio/deploy.yml" alt="Visit Website" /></a>
</p>

<p align="center">
  <strong>Convert Sigma rules to SIEM queries, directly in your browser.</strong>
</p>

<p align="center">
  You can access the tool at:<br />
  <a href="https://detection.studio"><strong>detection.studio</strong></a>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/images/studio-dark.png">
    <img src=".github/images/studio-light.png" alt="The Studio with a Sigma rule, its Splunk query, the test events it matched and the inspector">
  </picture>
</p>

## About

[detection.studio](https://detection.studio/) is a privacy-focused tool for security professionals to convert Sigma detection rules to SIEM-specific languages (like Splunk SPL, Elasticsearch ES|QL, Grafana Loki etc.) entirely in the browser. No server processing means your sensitive detection rules never leave your device.

> If you're unfamiliar with the Sigma detection format, or how it can benefit your SIEM detection strategy, [visit the documentation](https://sigmahq.io/) to get yourself familiarized.

## Features

- **In-Browser Conversion**: All conversions happen locally in your browser
- **Pipeline & Filter Templates**: Better support with intuitive UI
- **Persistent Workspaces**: Automatic saving to local storage
- **Share & Export**: Easily share your work or export to ZIP
- **Familiar Interface**: File-manager style UI for managing detection rules

## Build & Deploy Locally

To run detection.studio locally, follow these steps:

### Installation

After installing `bun` from https://bun.sh/, run the following commands

```bash
# Install dependencies (bun preferred)
bun install

# Start dev server
bun run dev

# Build for production
bun run build
```

## SIEM Support

[detection.studio](https://detection.studio/) currently supports conversion to:

- Splunk SPL
- Elasticsearch ES|QL
- Grafana Loki
- And more via the pySigma ecosystem

## Roadmap

The roadmap is [generally available here on Github](https://github.com/orgs/northsh/projects/1/views/1). The project is open-source and contributions are welcome.

## Contributing

Contributions are welcome! For feature requests, bug reports or questions, please open an issue. If you'd like to contribute code, please open a pull request.

- `bun` is the preferred package manager for the project

### Dependency compatibility

- The toolchain is Bun 1.5: `bun test`, `bun lint`, `bun fmt` and `bun build`
  (pysigma-node). `bun run check` runs lint, format check, types, unit tests and
  docs prose together.
- TypeScript stays on 6: `vue-tsc` needs the compiler API that TypeScript 7
  dropped, and `bun check` cannot read `.vue` files yet.
- The Rust lockfile retains pest 2.8.6 and its derive/generator packages. pest
  2.9.4 pulls in a stack-management dependency that fails to link on
  `wasm32-unknown-unknown` (`rust_psm_stack_pointer`).
- Browser tests can run alongside a development server using
  `CI=true PLAYWRIGHT_PORT=5174 bun run test` (after preparing the Sigma rules
  index, as in CI).

## License

This project is licensed under the [MIT License](LICENSE).

## Acknowledgements

- [SigConverter.io](https://sigconverter.io) - Server licensed under Apache 2.0
- [SigmaHQ](https://sigmahq.io/) - For the fantastic Sigma project
- [Pyodide](https://pyodide.org/) - For making Python in the browser possible

---

<p align="center">
  by north.sh
</p>
