# 安全政策

## 支援的版本

只有 0.2.1 會收到安全修補。更早的版本不在支援範圍內，請先升級到 0.2.1 再回報問題。

| 版本 | 是否支援 |
| --- | --- |
| 0.2.1 | 是 |
| 低於 0.2.1 | 否 |

## 回報漏洞

請不要用公開的 issue 回報安全問題。請改用 GitHub 的安全通報（security advisory）私下回報：到本專案的 Security 分頁，選「Report a vulnerability」。請附上重現步驟、影響範圍，以及你所用的版本與執行環境。我們收到後會儘速回覆，並在修補發布後給予致謝。在修補釋出前，請勿公開揭露細節。

## 驗證發行物

發行物由 `.github/workflows/release.yml` 在推上版本 tag 時於 GitHub Actions 建置，不在維護者的電腦上打包。每個 Release 附上 zip、zip 內同樣附帶的 CycloneDX SBOM、工具映像的 SBOM（amd64 與 arm64 各一份：`-tools-amd64.cdx.json`、`-tools-arm64.cdx.json`）與 `SHA256SUMS`，每個檔案都有 GitHub 以 Sigstore 簽署的建置來源證明（build provenance）。下載後：

```sh
sha256sum -c vibe-audit-<版本>.SHA256SUMS
gh attestation verify vibe-audit-<版本>.zip --repo chinchiang/MultiAgentBeta
```

第二個指令確認檔案是這個 repo 的 release workflow 從哪個 commit 建置的。工具映像由操作者自己依 `deploy/worker/Dockerfile.tools.locked` 建置，它的 SBOM 是依 Dockerfile 與鎖定檔列出的內容，請用與建置主機相同架構的那一份；不含基底映像本身的作業系統套件。

---

# Security Policy

## Supported Versions

Only 0.2.1 receives security fixes. Earlier versions are out of support; please upgrade to 0.2.1 before reporting an issue.

| Version | Supported |
| --- | --- |
| 0.2.1 | Yes |
| < 0.2.1 | No |

## Reporting a Vulnerability

Please do not report security issues through a public issue. Report privately through a GitHub security advisory instead: open the project's Security tab and choose "Report a vulnerability". Include reproduction steps, the impact, and the version and runtime you used. We will respond as soon as we can and credit you once a fix ships. Please do not disclose details publicly before the fix is released.

## Verifying a Release

Releases are built by `.github/workflows/release.yml` in GitHub Actions when a version tag is pushed, not packaged on a maintainer's machine. Each release carries the zip, the CycloneDX SBOM it also holds, the tool image's SBOMs (one each for amd64 and arm64: `-tools-amd64.cdx.json`, `-tools-arm64.cdx.json`) and `SHA256SUMS`, and every file has build provenance signed by GitHub through Sigstore. After downloading:

```sh
sha256sum -c vibe-audit-<version>.SHA256SUMS
gh attestation verify vibe-audit-<version>.zip --repo chinchiang/MultiAgentBeta
```

The second command confirms the file was built by this repository's release workflow and names the commit. The operator builds the tool image from `deploy/worker/Dockerfile.tools.locked`; use the SBOM for the architecture of the machine that builds it, which lists what that Dockerfile and its locks install, not the base image's own operating system packages.
