# Anubee: X-Ray Vision for Android Apps, Tracing Deeper with Every Sting

<p align="center" width="100">

<img src="assets/banner.png" alt="Anubee banner" width="800">

</p>

---

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-GPLv2-blue.svg"></a>
  <a href="#"><img src="https://img.shields.io/badge/Platform-arm64%20%7C%20aarch64-lightgrey"></a>
  <a href="#"><img src="https://img.shields.io/badge/Built%20With-eBPF-orange"></a>
  <a href="#"><img src="https://img.shields.io/badge/Focus-Android%20RASP%20%2F%20Malware%20Analysis-red"></a>
</p>

---

Anubee is a tool used for **analyzing Android application behavior dynamically**. It's designed to observe system and function calls at runtime, defeating various anti-static-reverse-engineering approaches such as **obfuscation** and **packer**-like behavior. It utilizes the **eBPF** technology, thus making it effective at bypassing mobile applications' **RASP** (Runtime Application Self-Protection), which is currently popular in high-risk applications such as banking, healthcare, and many others.

**Ever wanted to know exactly what an app is really doing?**

Anubee shows you, no matter how well it's hidden.

---

## Demo

### Desktop App

| Load a trace |
|:---:|
| Point [Anubee-Desktop](https://github.com/michaelaurelio/Anubee-Desktop) at a trace file and the run loads into a filterable table. |
| <img src="https://raw.githubusercontent.com/Ringoshiroku/Anubee-Demo-Media/main/assets/anubee-desktop-load-file.gif" width="800"> |

<br>

| Build the call graph |
|:---:|
| Selecting a table entry plots its nodes. Clicking one of those nodes then draws the connections between them. |
| <img src="https://raw.githubusercontent.com/Ringoshiroku/Anubee-Demo-Media/main/assets/anubee-desktop-load-graph.gif" width="800"> |

<br>

| Filter the trace |
|:---:|
| Type a library name, syscall, or plain text into the search bar and the table narrows to just those calls. |
| <img src="https://raw.githubusercontent.com/Ringoshiroku/Anubee-Demo-Media/main/assets/anubee-desktop-filtering.gif" width="800"> |

<br>

| Graph a specific call |
|:---:|
| Clicking through the graph for a filtered call surfaces each node's syscall, args, and backtrace in the inspector panel. |
| <img src="https://raw.githubusercontent.com/Ringoshiroku/Anubee-Demo-Media/main/assets/anubee-desktop-specific-graph.gif" width="800"> |

<br>

| Confirm a suggested tag |
|:---:|
| The `Suggestions` panel surfaces candidate RASP checks from a heuristic scan. Confirming one turns its dashed border solid to show it's been reviewed. |
| <img src="https://raw.githubusercontent.com/Ringoshiroku/Anubee-Demo-Media/main/assets/anubee-desktop-choice.gif" width="800"> |

### MCP Integration

| Drive Anubee from chat |
|:---:|
| [`anubee-mcp`](tools/anubee-mcp) lets your LLM client run the `anubee` CLI for you. Just ask, and it picks the right command for the live device on its own. This run asks it to list the native libraries [Anubee-Detector](https://github.com/michaelaurelio/Anubee-Detector) has loaded at runtime. |
| <img src="https://raw.githubusercontent.com/Ringoshiroku/Anubee-Demo-Media/main/assets/anubee-mcp-demo.gif" width="800"> |

### Android Malware Analysis

| Catch a mass file delete |
|:---:|
| `mod massdelete-detect` watches renameat/unlinkat activity and alerts once a burst of distinct files get touched in a short window. This run attaches to the demo app mid-delete. |
| <img src="https://raw.githubusercontent.com/Ringoshiroku/Anubee-Demo-Media/main/assets/mod-massdelete-demo.gif" width="800"> |

<br>

| Catch data leaving after a sensitive read |
|:---:|
| `mod exfil-detect` arms on a credential or media-shaped file read, then tracks the outbound byte volume that follows. This run attaches to the demo app mid-transfer. |
| <img src="https://raw.githubusercontent.com/Ringoshiroku/Anubee-Demo-Media/main/assets/mod-exfil-demo.gif" width="800"> |

---

## Why Anubee?

- **Mostly invisible while it works.** Anubee watches an app from a distance instead of
  living inside it, so most of what it does never trips the app's own security checks.
- **Reveals code the app tries to hide.** Some apps scramble their own code and only
  unlock it while running, hoping nobody's watching at that exact moment. Anubee catches
  that code the instant it's unlocked, so you get to see what was actually hidden.
- **Explains actions, not just logs them.** Every action an app takes gets traced back to
  the exact piece of code responsible, so even code deliberately written to be hard to
  follow still can't hide what it's really doing.
- **Comes with Android malware analysis built in.** Anubee already catches files being
  deleted in bulk, data being quietly leaked out, permissions being abused, and the
  screen being secretly recorded.

---

## Capabilities

| Subcommand | What it's for |
|---|---|
| `anubee syscalls` | Watches what an app does without it ever knowing, the quiet default |
| `anubee funcs` | Captures deep function-level detail: arguments, return values, and timing |
| `anubee lib` | Finds every native library an app loads, even ones it only loads mid-run |
| `anubee dump` | Pulls packed or encrypted code out of a running app and rebuilds it into a file you can open in a disassembler |
| `anubee correlate` | Ties a specific function to the syscalls it triggers |
| `anubee trace` | Runs `syscalls` and `funcs`/`lib` together in one launch |
| `anubee mod` | Runs ready-made analyzers for specific malware behavior; `anubee mod triage` runs every stealthy one at once |
| `anubee mark` | Writes a timestamped lab-action marker (e.g. `launch`, `stop`) to a file, on the same clock as the tracers |

To read an `anubee mod` run as one page (what the sample did, in order, with the lab's own actions told apart), write its run view on the host: `python3 tools/anubee-mcp/mod_findings.py report noise.json run.jsonl --html run.html [--marks run.marks]`. The file is self-contained and opens in any browser. Hosts, IPs and URLs the sample contacted are shown defanged (`evil[.]com`, `hxxp://...`) so they cannot be clicked by accident; each indicator has Copy, and indicators whose shown value differs from the raw one (network values) also have Copy raw. Anubee Desktop shows the same view in its Run tab (Open JSONL on a mod run).

---

## Quick Start

**Get started:** one static `anubee` binary, nothing else to install. Grab it and run your first trace. Full walkthrough, prerequisites included: [`docs/getting-started.md`](docs/getting-started.md).

**Full capability:** [Anubee-Desktop](https://github.com/michaelaurelio/Anubee-Desktop) drives `anubee` for you and turns its raw output into something you can actually read. [Grab it here](https://github.com/michaelaurelio/Anubee-Desktop) and follow its README.

**Full usage documentation:** [`docs/README.md`](docs/README.md), which engine to pick and how to use each.

---

## Detonate a Sample Safely

`tools/detonate/anubee` runs on your computer and drives a rooted lab phone over USB: it installs one sample, traces it with `anubee mod triage`, collects the evidence, puts the phone back to its clean state and opens a timeline page of what the sample did. The sample is never run on the computer.

**You need**

- Host tools on your computer: `adb`, `aapt`, `apksigner`, `zipalign`, `7z`, `keytool` (JRE; setup uses it once to create the lab signing keystore), `python3` (3.10 or newer, standard library only). Setup tells you what is missing. In Windows hotspot mode setup also finds the Windows python (`where.exe python`) that runs the fake internet and asks you to confirm it.
- A rooted lab phone with nothing you care about on it, a built `build/anubee`, and USB debugging on. No SIM, mobile data off, Bluetooth off, no tethering.
- A Wi-Fi network with **no uplink**: the Windows mobile hotspot (the tool starts it from WSL) with no shared internet connection, or your own router with the WAN cable unplugged (`hotspot_mode` `router`). The tool proves it instead of trusting it: `check` lets a few test packets to two public addresses through the phone's jail (root-only, for a few seconds) and refuses if anything answers; in Windows mode it also stops the hotspot. Windows can route hotspot clients out through any connection with internet, such as the laptop's own Wi-Fi, even when the hotspot shares from an unplugged port, so if `check` refuses here, take the laptop off the internet during runs or use a router with no WAN cable. Router mode also asks you once at setup to type `yes` that the router has no WAN/internet cable, and stores that with the time in `lab.json`. The phone also carries a firewall jail that blocks every interface but loopback, so a sample talks only to a fake internet on your computer.

**The flow**

```sh
tools/detonate/anubee detonate setup        # once: jail, Wi-Fi, clean-phone baseline (asks questions)
tools/detonate/anubee detonate check        # before a session: is the lab isolated?
tools/detonate/anubee detonate sample.apk   # or a 64-hex sha256 of ~/anubee-lab/samples/<sha256>.zip
tools/detonate/anubee detonate report RUN_DIR   # rebuild a run's page later
tools/detonate/anubee detonate clean        # put the phone back to the baseline
```

`detonate` takes `--minutes N` (default 4), `--family NAME` (names the run folder) and `--no-grant` (skip the automatic permission grants). Each run lands in `~/anubee-lab/runs/<time>-<family>-<sha8>/` with `report.html` inside. After a first setup, `anubee detonate relearn` traces a few preinstalled apps so the page can hide the noise every app on your phone makes.

Every action lives under `anubee detonate` (`setup`, `check`, `report`, `clean`, `relearn`; `batch` is reserved and arrives in a later version). Any other first word, `check` included, is forwarded to the anubee on the phone. A sample file named like a command needs a path prefix (`./check`). `anubee detonate --help` lists them.

**Exit codes of `detonate`**

| Code | Meaning |
|---|---|
| 0 | Done: collected, phone clean, report written |
| 2 | Usage error, or the sample was refused |
| 3 | Preflight failed: the lab is not isolated, nothing was touched |
| 4 | Phone not clean or not ready before the run (nothing installed) |
| 5 | The phone is **not clean** after cleanup: run `anubee detonate clean` |
| 6 | Collection failed: the run stays on the phone and the sample is disabled, not removed |
| 7 | Run error (install or tracer start failed); stopped, collected and cleaned |
| 130 | Interrupted; stopped, collected and cleaned |

If several apply the order is 6, 5, 7, 130. Details, safety rules and known limits: DOCUMENTATION.md, "anubee detonate". A general walkthrough of reading a run: [`docs/malware-analysis.md`](docs/malware-analysis.md).

---

## Run It Past a Tool Built to Catch It

Rather than just claim Anubee is stealthy, we tested it against a tool built to catch exactly this kind of tracer.

[Anubee-Detector](https://github.com/michaelaurelio/Anubee-Detector) is a dedicated tripwire for exactly this kind of tool. It loops real security checks and flips its screen red the instant it senses it's being watched.

<table>
<tr>
<td align="center" width="33%"><img src="assets/detector-clean.png" width="220"><br><sub>Clean baseline. SECURE, 0/4 tripped.</sub></td>
<td align="center" width="33%"><img src="assets/detector-autoloop.png" width="220"><br><sub>Auto-loop on, re-checking continuously. Still SECURE, 0/4.</sub></td>
<td align="center" width="33%"><img src="assets/detector-compromised.png" width="220"><br><sub>Run one that does: 1/4 tripped, banner turns COMPROMISED.</sub></td>
</tr>
</table>

Anubee's quiet capabilities never leave a footprint. That's why they never tripped the detector.

Then we ran one that does leave a footprint. The detector caught it immediately.

That's what "mostly invisible while it works" actually looks like. [Go try it yourself](https://github.com/michaelaurelio/Anubee-Detector). The detector's open source too.

---

**Curious how any of this actually works under the hood?** 

Full architecture, engine internals, the trace schema, detectability analysis, and known limitations live in [DOCUMENTATION.md](DOCUMENTATION.md).

---

## License

See [LICENSE](LICENSE).

---

## Authors

- [michaelaurelio](https://github.com/michaelaurelio)
- [chronopad](https://github.com/chronopad)
- [Ringoshiroku](https://github.com/Ringoshiroku)
