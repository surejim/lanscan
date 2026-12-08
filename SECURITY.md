# Security policy

lanscan-web runs with root rights on a home network and has a login page, so security reports are very welcome.

## Reporting a vulnerability

Please **do not open a public issue** for a security problem. Use GitHub's private vulnerability reporting instead: on the repository page open **Security → Report a vulnerability**. Only the maintainers can see the report.

Please include what you found, how to reproduce it (version, settings, the request or steps), and what an attacker could do with it. You will get an answer as soon as possible; once a fix is released the report can be made public, with credit if you want it.

## Supported versions

Only the latest release gets security fixes.

## Scope notes

- The web page is meant for the local network or a VPN. It has no TLS of its own; use a reverse proxy for HTTPS and do not expose it to the internet.
- The passive listener and the scanner need root (or `CAP_NET_RAW`); the program never binds a raw port or changes the firewall.

---

# 安全策略

请**不要在公开的 Issue 里报告安全问题**，使用 GitHub 的私下报告：在仓库页面打开 **Security → Report a vulnerability**，只有维护者能看到。请写明问题、复现方法（版本、设置、请求或步骤）以及可能造成的影响。只有最新版本会修复安全问题。
