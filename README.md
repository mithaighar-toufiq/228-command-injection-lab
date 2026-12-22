# 228 Command Injection Lab - Cybersecurity

Built by MITHAIGHAR TOUFIQ

An offline, single-page lab for OS command injection: how shell metacharacters
in user input add extra commands, and how an allow-list plus argument arrays
(no shell) prevent it. Open `index.html` in any browser - no server, no
network, no external assets.

## What it shows

- A simulated "ping a host" tool with two implementations:
  - **Vulnerable:** builds one shell string, `ping -c 1 " + host`. A small
    display-only shell parser shows how `;`, `&&`, `|`, `>`, `$( )` and
    backticks split the string into extra commands, substitutions and
    redirections.
  - **Safe:** validates the host against a strict hostname/IPv4 allow-list
    (rejecting metacharacters, whitespace and a leading hyphen, which also
    stops option injection), then calls ping with an argument array and no
    shell.
- Presets for legitimate hosts and classic payloads, a step-by-step parse,
  a verdict, simulated output, and a live shell-escaping demonstration
  presented as defense in depth only.

## Safety

Nothing is executed. There is no shell, no ping and no network call in this
page; payloads are only parsed as text and shown back with escaped output.

**For learning and your own systems only. Never test other people's systems
without permission.**

## Honest limits

- The shell parser is a teaching model: it does not implement quoting rules,
  globbing, variable expansion or every operator of a real POSIX shell.
- Simulated ping output is invented; no DNS lookup or packet occurs.
- Real allow-lists must match the exact input shape the feature needs; this
  hostname rule is an example, not a universal validator.
