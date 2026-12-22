(function () {
  "use strict";
  function $(id) { return document.getElementById(id); }
  function mode() {
    var r = document.querySelector('input[name="mode"]:checked');
    return r ? r.value : "vulnerable";
  }
  // Strict hostname / IPv4 allow-list. Returns "" when valid, else the reason.
  function validateHost(host) {
    if (!host) return "host is empty";
    if (host.length > 253) return "host is longer than 253 characters";
    if (host.charAt(0) === "-") return "host starts with a hyphen, which programs read as an option flag (option injection)";
    if (/\s/.test(host)) return "host contains whitespace, which would split into extra arguments";
    var meta = host.match(/[;&|`$<>(){}\\!#*?~'"\n\r]/);
    if (meta) return "host contains the shell metacharacter " + JSON.stringify(meta[0]);
    var labels = host.split(".");
    for (var i = 0; i < labels.length; i++) {
      if (!/^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/.test(labels[i])) {
        return "label " + JSON.stringify(labels[i]) + " is not a valid hostname label (letters, digits, inner hyphens only)";
      }
    }
    if (labels.length === 4 && labels.every(function (l) { return /^\d+$/.test(l); })) {
      for (var j = 0; j < 4; j++) {
        if (parseInt(labels[j], 10) > 255) return "IPv4 octet " + labels[j] + " is above 255";
      }
    }
    return "";
  }
  function shellEscape(s) {
    return "'" + String(s).replace(/'/g, "'\\''") + "'";
  }
  // Tiny shell parser for display only: splits a command string on the
  // operators a real shell would honor. Nothing here is ever executed.
  function parseShell(command) {
    var segments = [], operators = [], substitutions = [], redirects = [];
    var current = "", i = 0;
    while (i < command.length) {
      var two = command.substr(i, 2), ch = command.charAt(i);
      if (two === "$(") {
        var close = command.indexOf(")", i + 2);
        var inner = close === -1 ? command.slice(i + 2) : command.slice(i + 2, close);
        substitutions.push(inner);
        current += two + inner + (close === -1 ? "" : ")");
        i = close === -1 ? command.length : close + 1;
        continue;
      }
      if (ch === "`") {
        var end = command.indexOf("`", i + 1);
        var bt = end === -1 ? command.slice(i + 1) : command.slice(i + 1, end);
        substitutions.push(bt);
        current += "`" + bt + (end === -1 ? "" : "`");
        i = end === -1 ? command.length : end + 1;
        continue;
      }
      if (two === "&&" || two === "||") {
        segments.push(current.trim()); operators.push(two); current = ""; i += 2; continue;
      }
      if (ch === ";" || ch === "|" || ch === "&" || ch === "\n") {
        segments.push(current.trim()); operators.push(ch === "\n" ? "newline" : ch); current = ""; i++; continue;
      }
      if (ch === ">" || ch === "<") {
        redirects.push(ch); current += ch; i++; continue;
      }
      current += ch; i++;
    }
    segments.push(current.trim());
    return { segments: segments.filter(function (s) { return s.length > 0; }),
      operators: operators, substitutions: substitutions, redirects: redirects };
  }
  function fakePing(host) {
    var ip = /^\d+\.\d+\.\d+\.\d+$/.test(host) ? host : (host === "example.com" ? "93.184.215.14" : "203.0.113.10");
    return "PING " + host + " (" + ip + "): 56 data bytes\n" +
      "64 bytes from " + ip + ": icmp_seq=0 ttl=64 time=12.3 ms\n" +
      "(simulated output - no packet was sent)";
  }
  function setVerdict(cls, text) {
    var v = $("verdict");
    v.className = "verdict " + cls;
    v.textContent = text;
  }
  function setSteps(steps) {
    $("parseSteps").innerHTML = "";
    steps.forEach(function (s) {
      var li = document.createElement("li");
      li.textContent = s;
      $("parseSteps").appendChild(li);
    });
  }
  function updateEscape() {
    $("escapeOut").textContent = "ping -c 1 " + shellEscape($("hostInput").value);
  }
  function run() {
    var host = $("hostInput").value.trim();
    updateEscape();
    if (!host) {
      $("codeOut").textContent = "-";
      setSteps(["Validation: the host field is empty, so nothing runs in either mode."]);
      setVerdict("blocked", "Rejected: enter a hostname or IP address first.");
      $("outputOut").textContent = "-";
      return;
    }
    if (mode() === "safe") { runSafe(host); } else { runVulnerable(host); }
  }
  function runVulnerable(host) {
    var command = "ping -c 1 " + host;
    $("codeOut").textContent = "shell.exec(\"" + command + "\")  // one string handed to a shell";
    var parsed = parseShell(command);
    var steps = ["The shell receives one string and parses it before running anything: " + command];
    parsed.operators.forEach(function (op) {
      steps.push("Operator " + JSON.stringify(op) + " found: the shell treats what follows as a separate command.");
    });
    parsed.substitutions.forEach(function (sub) {
      steps.push("Command substitution found: the shell would run " + JSON.stringify(sub) + " first and paste its output into the ping command.");
    });
    parsed.redirects.forEach(function (r) {
      steps.push("Redirection " + JSON.stringify(r) + " found: the shell would redirect output to a file instead of the screen.");
    });
    steps.push("Commands the shell would run, in order: " + parsed.segments.map(function (s, idx) { return (idx + 1) + ") " + s; }).join("   "));
    setSteps(steps);
    var hostError = validateHost(host);
    var injected = parsed.segments.length > 1 || parsed.substitutions.length > 0 || parsed.redirects.length > 0;
    if (injected) {
      setVerdict("injected", "INJECTION: the input escaped the ping argument and added " +
        (parsed.segments.length - 1 + parsed.substitutions.length) +
        " extra command(s) the shell would run with the server's privileges. Switch to safe mode and run the same input.");
      var extra = parsed.segments.slice(1).concat(parsed.substitutions);
      $("outputOut").textContent = fakePing(host.split(/[\s;&|]/)[0]) +
        "\n[simulated] extra command(s) would now run on the server: " + extra.join(" ; ") +
        "\n(not executed here - this page has no shell)";
      return;
    }
    if (host.charAt(0) === "-") {
      setVerdict("injected", "OPTION INJECTION: no shell operator was needed. Ping reads " + JSON.stringify(host) +
        " as its own option flag, which can change what the program does. The safe allow-list rejects a leading hyphen.");
      $("outputOut").textContent = "[simulated] ping would interpret " + host + " as an option, not a host.";
      return;
    }
    if (hostError) {
      setVerdict("injected", "UNSAFE INPUT REACHED THE SHELL: " + hostError +
        ". It did not add a command this time, but unvalidated input in a shell string is one metacharacter away from injection.");
      $("outputOut").textContent = "[simulated] ping received the raw argument(s): " + host;
      return;
    }
    setVerdict("ok", "Worked - but only because this input happened to contain no metacharacters. The code is still one crafted input away from injection.");
    $("outputOut").textContent = fakePing(host);
  }
  function runSafe(host) {
    $("codeOut").textContent = "execFile(\"ping\", [\"-c\", \"1\", " + JSON.stringify(host) + "])  // argument array, no shell";
    var error = validateHost(host);
    if (error) {
      setSteps([
        "Allow-list validation runs before anything executes.",
        "Rejected because " + error + ".",
        "Even if it had passed, the value would be a single array argument with no shell to interpret metacharacters."
      ]);
      setVerdict("blocked", "BLOCKED by the allow-list: " + error + ". Nothing ran.");
      $("outputOut").textContent = "-";
      return;
    }
    setSteps([
      "Allow-list validation passed: " + JSON.stringify(host) + " is a well-formed hostname or IP.",
      "Ping is called directly with an argument array. There is no shell, so metacharacters would have no special meaning even if present."
    ]);
    setVerdict("ok", "Safe: validated host passed as a single argument. Exactly one ping runs.");
    $("outputOut").textContent = fakePing(host);
  }
  $("runBtn").addEventListener("click", run);
  $("hostInput").addEventListener("input", updateEscape);
  $("hostInput").addEventListener("keydown", function (ev) { if (ev.key === "Enter") run(); });
  Array.prototype.forEach.call(document.querySelectorAll("#presets button"), function (b) {
    b.addEventListener("click", function () {
      $("hostInput").value = b.getAttribute("data-host");
      run();
    });
  });
  Array.prototype.forEach.call(document.querySelectorAll('input[name="mode"]'), function (r) {
    r.addEventListener("change", run);
  });
  updateEscape();
})();
