# AFTERLIGHT / 2216

A fictional, cyber-futurist small-business security self-check prototype inspired by the year 2216. It turns four self-reported answers into practical next-step suggestions.

## Run locally

Open `index.html` in a modern web browser. No build step or server is required.

## Optional open-source recon paths

The page includes a local command builder for two passive reconnaissance options:

- **Subfinder** builds `subfinder -d <domain> -silent`, using its passive online sources.
- **OWASP Amass** builds `amass enum --passive -d <domain>`, explicitly selecting Amass's purely passive mode.
- **Self-check only** keeps the original browser-only checklist and generates no command.

Enter only a domain you own or are authorized to assess. The page validates the domain and displays or copies a command; it does not install tools, execute commands, make network requests, or scan anything. If you run a generated command yourself, the selected tool will query its configured data sources. Review the tools' source policies and output before use.

Official references: [Subfinder overview](https://docs.projectdiscovery.io/opensource/subfinder/overview) · [OWASP Amass user guide](https://github.com/owasp-amass/amass/blob/master/doc/user_guide.md).

## Privacy and scope

This is a concept prototype, not a security scan or assessment. The self-check answers and command-builder input stay in the page in your browser. It does not connect to accounts or systems; any external activity happens only if you copy and run a command outside the page.
