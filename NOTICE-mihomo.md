# Third-party notice: mihomo

This application bundles an unmodified **mihomo** binary as a sidecar process
for the desktop proxy-pool engine.

- Project: mihomo (MetaCubeX)
- Version bundled: **v1.19.35**
  - Windows x64: `mihomo-windows-amd64-compatible-v1.19.35.zip`
  - macOS arm64: `mihomo-darwin-arm64-v1.19.35.zip`
  - macOS amd64: `mihomo-darwin-amd64-v1.19.35.zip`
- License: **GNU General Public License v3.0 (GPL-3.0)**
- Source code: https://github.com/MetaCubeX/mihomo
- Release page: https://github.com/MetaCubeX/mihomo/releases/tag/v1.19.35

The binary is downloaded at build time by `scripts/fetch-mihomo.mjs` from the
official release above and is run as a separate process; no mihomo source code
is included in this repository. The full GPL-3.0 license text is available at
https://www.gnu.org/licenses/gpl-3.0.html and in the upstream repository.
