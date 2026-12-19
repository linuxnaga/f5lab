# Security

## Reporting a problem

Please report security problems privately through GitHub: on this repository, open **Security**,
then **Report a vulnerability**. Do not open a public issue for them. Include what you found,
how to reproduce it, and which version or commit you used. You should get a reply within a week.

## What the toolkit does with your data

- The toolkit tabs run entirely in your browser. Configs, archives, logs and policies you open
  are read on your device; each tool page has a content security policy (`connect-src 'none'`)
  that stops it from sending anything over the network.
- "Remember on this device" is off unless you turn it on. When on, the config shared between
  tabs is kept in this browser's IndexedDB only; "Forget it now" deletes it.
- The sanitizer's replacement list (CSV) can turn sanitized text back into the original: keep it
  to yourself.
- LabForge AI is different: it talks to its own backend, which calls an LLM provider and your
  hypervisor to build labs. Do not paste production configs into lab prompts.

- "Ask about a config" is off unless `LABFORGE_ASK_CONFIG=true`. When on, the cleaned text you were
  shown goes to the AI provider you set up, and only after you press "Send this".
- LabForge has no logins unless `LABFORGE_LOGIN=true`. Without them, keep it on your own computer or
  a network you trust. With them, put HTTPS in front when others reach it over a network.

## Supported versions

Only the latest release gets fixes.
