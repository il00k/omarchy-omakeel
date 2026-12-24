# Help

This page lists every view, control, key, and command in OmaKeel 1.5.0. If you have just installed it, start with the [Quick Start](quickstart.md). To learn what to do with a finding, read [How to use OmaKeel day to day](#how-to-use-omakeel-day-to-day), [What to do with each finding](#what-to-do-with-each-finding), and [Pin, dismiss, snooze, or fix](#pin-dismiss-snooze-or-fix).

## How to use OmaKeel day to day

OmaKeel never changes anything on its own. It looks, tells you what it found, and hands you the fix to run yourself. A normal check-in takes a few minutes:

1. **Look at the bar.** No shield means nothing is urgent and there are no warnings. A shield with ▲ and a number, such as `▲ 3`, means something is urgent, and the number counts urgent and warning findings together. A shield with ◆ and a number, such as `◆ 2`, means warnings and nothing urgent. A shield with ✓ means all is clear, and shows only while **Always show icon in bar** is on. A shield with **?** means OmaKeel cannot say the machine is clear, for example because a check could not run, the last scan could not be read, or the first scan failed. A shield with **…** means the first scan is running.
2. **Open the board.** Click the shield to open the peek card, then press **Open board**.
3. **Read the header.** The **Urgent**, **Warning**, **Quiet**, **Snoozed**, and **Dismissed** numbers at the top only count the findings. They are not buttons. The **System posture** strip shows the running kernel, whether a reboot is needed, whether the firewall (ufw) is on, and **Machine scan**: how many developer tools and which kernel the machine scan checked. Below the title, a line such as "Since the last scan: 1 new, 0 resolved." tells you what changed. On a short board these are hidden to leave room for the list.
4. **Narrow the list.** Press a filter button above the search box, such as **Urgent (3)** or **Warning (1)**, to see only those findings. The filters always show the counts, also on a short board. You can also type in the search box, for example a package name, a port number, or `drift`.
5. **Pick a finding.** Click it, or press `j` and `k`. Its detail on the right has these cards:
   - **Overview** says what was found and why it matters.
   - **Proof & location** shows what OmaKeel saw and where, such as a file and line. A key or password is always shown as `[redacted]`.
   - **CVEs** lists each known flaw. For a Docker image (deep Docker scan) it lists up to 300, known-exploited ones first, with details for the 150 most serious; the counts cover every one. A package's flaws link to the Arch Security Tracker and NVD; a developer tool's, the kernel's or a Docker image's link to NVD only.
   - **Recommended fix** says what to do.
6. **Choose how to fix it.** OmaKeel never runs a fix for you:
   - **Copy fix** copies a command. It shows only when the fix has a command. Paste it into a terminal, read it, and run it yourself. Some findings have no command. For drift you reviewed and trust, press **Pin this change** instead. See [Pin a change you trust](#pin-a-change-you-trust).
   - **Copy fix prompt** copies a ready-made request for the agent you pick under **Prompt for**. Paste it into that agent.
   - **Send to agent** opens your default AI agent with the finding, but only after you press **Launch**. That press only starts the agent. Claude Code, Codex, Grok, Antigravity, and Pi start in a plan or read-only mode. Other agents start with their own permission settings, so check them. Either way, read each change the agent proposes before you allow it. See [Send to agent](#send-to-agent).
7. **Press Rescan.** When the scan ends, a fixed finding is gone from the list, and the header counts it as resolved. Sending a finding to an agent does not mark it fixed. Only a rescan does.

If you are not sure what a finding means for you, read the next section before you change anything.

## What to do with each finding

Some findings are **expected**. OmaKeel is right that something changed or looks unusual, and you or a program you trust made the change on purpose. A skill that updated itself, or a test server you started, are both expected. OmaKeel cannot tell an expected finding apart from a real one. Only you can.

Knowing who made a change is not the same as knowing it is safe. Even when you made the change yourself, review the risk before you accept it:

- Fix exposed keys and unsafe permissions, even ones you added.
- Pin only drift you have reviewed and trust.
- Dismiss only a warning or quiet finding you checked, expect to keep, and want to see again if it changes.
- Snooze only when you understand the risk that is left and accept it.

### Packages and CVEs

A package finding (an id such as `pkg:openssl`) means an installed package has a known security flaw, called a CVE.

1. Check the level. **Urgent** means the flaw is on CISA's list of flaws being exploited, or it is High or Critical, has a fix, and a running program uses the package. Otherwise, **Warning** means it is High or Critical and has a fix. **Quiet** means there is no fix yet, or the flaw is low or medium.
2. Read **Overview**. "A running program loads this package." means a running program uses the affected package, so reviewing and updating it comes first. "The package is installed and not loaded by a running program." means it is less pressing.
3. Read **Recommended fix**. When it says "The fix is available now", run `omarchy update` in a terminal (or `sudo pacman -Syu` outside Omarchy). Then restart the programs it names, or reboot.
4. Press **Rescan** to confirm the finding is gone.

Read the whole **Recommended fix** card, because it can say more than one thing:

- "Arch has no fixed version" means there is nothing to install today. Check again after your next update.
- "not on your mirror yet" means part or all of the fix has not reached your download server (mirror). If the card also says your mirror has a version that fixes some of the flaws, run the update now, and again later. If it does not, wait and update later.

Many quiet package findings are normal on any Arch system. [Scoring rules](scoring.md#vulnerable-packages-cve-package) explain each case.

### Open ports and network services

A port finding (an id such as `exposure:tcp:9000`) means a program is listening on every network interface, so other machines can try to connect to it.

1. Look at **Proof & location**. It names the port and, when OmaKeel can see them, the program behind it (for example `sshd` or `node`) and any Docker container.
2. Decide whether you know that program:
   - **You started it on purpose**, such as a development server you are testing: it is expected. If only this computer needs it, set the program to listen on `127.0.0.1` instead, and the finding goes away. If other machines must reach it, check that the firewall allows only what you mean to allow. When you accept that it can be reached and expect it to stay, press **Dismiss as expected**. It comes back on its own if a new program uses the port. For a short test, snooze it with **Acknowledge 7d** or **Acknowledge 30d** instead.
   - **You do not recognize it**: stop or remove the program, or turn the firewall on (see the next part).
3. Press **Rescan** after any change.

**Urgent** means the firewall is off, could not be read, or by default lets connections in. **Warning** means the firewall is on and blocks new connections by default, and the port is new since the last scan. **Quiet** means the same default, and the port is already known. OmaKeel reads only whether ufw is on and its default rule. It does not read the rules you added for single ports, and it does not test a connection. A rule such as `ufw allow 9000` can still let other machines in, even when the finding is Quiet. Check your rules with `sudo ufw status verbose` before you count a port as protected or snooze it.

A Docker port is always **Urgent**, because Docker goes around ufw. Publish it on `127.0.0.1` instead.

### Firewall, SSH, and reboots

The **System posture** strip and these findings cover how the machine as a whole is set up.

- **Firewall off or missing** (`firewall-off`, Warning): Omarchy uses ufw. The fix copies a command that turns it on, and when ufw is missing, installs it and turns it on in one go. If you connect to this computer over SSH from another one, do not run that command as it is. Follow the SSH steps below first, or you can lock yourself out.
- **SSH**: OmaKeel has no SSH check of its own. An SSH server can show up as a port finding, on port 22 by default (`exposure:tcp:22`). The finding does not always name the program, and an SSH server that listens on only one network address has no finding at all. So check the port yourself.
  - If you never log in to this computer from another one, you can stop and disable SSH with `sudo systemctl disable --now sshd`.
  - If you do log in from another computer, keep your current SSH session open and follow these steps:
    1. Find the port SSH listens on: `sudo ss -tlnp | grep ssh`. The number after the last `:` in the address is the port, usually `22`.
    2. If ufw is missing, install it, but do not turn it on yet: `sudo pacman -Syu --needed ufw`.
    3. Allow that port: `sudo ufw allow 22/tcp`, with your own port in place of `22`. For port 22, `sudo ufw allow SSH`, Omarchy's name for it, does the same.
    4. Turn the firewall on: `sudo ufw enable`. Over SSH it asks "Command may disrupt existing ssh connections. Proceed with operation (y|n)?". Type `y` and press Enter. Any other answer leaves the firewall off.
    5. Open a second SSH session from the other computer. Close the first one only once the second one logs in.
- **Reboot needed** (`kernel-reboot`, Urgent): a newer kernel is installed, and its fixes start only after a reboot. Save your work and reboot when it suits you.

Make these changes one at a time, then press **Rescan**, so you can see what each one did.

### Docker containers and images

These findings come from the **Docker containers and images** check. They appear only when Docker is installed and running. OmaKeel looks with read-only Docker commands and never downloads, starts, stops or deletes anything.

A container is a program Docker runs from an **image**, a saved copy of that program's software. A container keeps using the copy it started from, even after a newer copy is downloaded, until you start it again.

- **"… runs an old copy of its software"** (`docker:image:<container>`): the image was built over six months ago (Quiet), or over a year ago (Warning). Old copies often miss security fixes. Download the newest copy and start the container again. If you started it with Docker Compose, open a terminal in the folder shown under **Proof & location** (when no folder is shown, the one that holds the project's Docker Compose file, usually `compose.yaml` or `docker-compose.yml`) and run the command shown, `docker compose -p <project> pull && docker compose -p <project> up -d`. OmaKeel fills in your project's name, so the stack you already run is the one started again, not a new one named after the folder. Otherwise, run the `docker pull` command shown, then remove the container and create it again with the same settings. If the image is pinned to one exact copy (its name ends in `@sha256:` and a long code), no download command is shown, because downloading again gives the same old copy: change the pin to a newer copy, then start the container again.
- **"… still runs the old copy of its software"**: a newer copy is already downloaded, but the container still runs the old one. Start it again from the newer copy: the `docker compose -p <project> up -d` command shown, in its folder, or remove and recreate the container.
- **"… runs an older copy of … than Docker Hub has"** (`docker:update:<container>`, only with **Newer Docker images online** on): Docker Hub has a newer copy than yours. Download it and start the container again, as above. You see this card only while the image is under six months old. If it is older, you see "… runs an old copy of its software" instead, and Docker Hub's answer is listed under **Proof & location**.
- **The image's name now points at a different copy, not a newer one**: this shows on an old-copy or Docker Hub card, under **Recommended fix**, with no command. Someone gave the name the container uses to another, older copy. Starting the container again the way you did before would switch it to that other copy. First decide which copy you want. To keep the one it runs now, set the container to that exact copy by its image id (the 12-character code at the start of **Proof & location**), or give that copy its own name, and only then create the container again.
- **"Unused Docker images are taking up disk space"** (`docker:dangling`, Quiet): old copies with no name that no container uses. `docker image prune` deletes them. It asks before it deletes anything, and keeps every image a container uses.
- **Expected**: you keep an older version on purpose, for example a database version your app needs. Press **Dismiss as expected**. It comes back if the container gets another image, a newer copy is downloaded, or the image passes a year.
- **"OmaKeel cannot see Docker"**: Docker said permission denied, usually because your user is not in the `docker` group. Anyone in that group can take full control of the computer through Docker, so adding yourself is a real choice. If you do not want that, switch **Docker containers and images** off on the **Checks** tab. See [Troubleshooting](troubleshooting.md#docker-containers-and-images-are-not-checked).

Removing a container keeps your images, and keeps any data you stored in a Docker volume. Data stored only inside the container is lost, so check where your app keeps its data before you remove it.

### Developer tools (Node.js, Python, Go and more)

These findings come from the **Developer tools** check. A developer tool is a program such as Node.js, Python or Go that runs code you or your projects write. Tools you installed with pacman are checked by the Arch advisory check, like every other package. This check covers the ones pacman does not know about: tools installed by mise, nvm, asdf or pyenv, or by hand. Node.js, pnpm and Go are checked against public security lists; Python, Bun, Deno and Ruby installed outside pacman are listed on the **Machine scan** card but not checked yet.

- **"Node.js 26.13.1 has a known security flaw"** (`runtime:node:26.13.1`): a Critical or High flaw is known in that exact version. The card says where it is installed (for example "Installed by mise at ~/.local/share/mise/installs/node/26.13.1"), which flaws (with links to NVD), and the first release that fixes them.
  - **Your default version** (Urgent): the version you get when you type `node` outside a project. Run the command shown, such as `mise use -g node@26.15.1`, to install the fixed release and make it your default. OmaKeel never runs it.
  - **Installed, not your default** (Warning): it is on disk, but only runs when a project asks for it, so it matters less. If no project needs it any more, the command shown, such as `mise uninstall node@26.13.1`, removes it. If a project still asks for it, move that project to the fixed release.
  - **No fixed release yet** (Quiet): there is nothing to install yet. OmaKeel shows the command once a fix is out.
  - **Installed by hand**: OmaKeel cannot tell which installer put it there, so it shows no command. Update it the way you installed it.
  - **Default unknown** (Warning): OmaKeel could not tell whether this is your default version (for example an nvm default of `lts/*`). It shows no command; check whether you still use it, then update or remove it with the tool that installed it.
- **"OmaKeel could not read mise's list of tools"**: mise answered in a way OmaKeel could not read. Run `mise ls` in a terminal, then rescan.
- The **Machine scan** card on the **Checks** tab lists every tool OmaKeel found, with its version, how it was installed, whether it is your default, and whether it was checked. A tool with no public list OmaKeel trusts yet (Python, Bun, Deno and Ruby installed outside pacman) is listed but not checked.

### Kernel security fixes

These findings come from the **Kernel security fixes** check. The kernel is the core of Linux. OmaKeel asks a public list (OSV) which known flaws affect the exact kernel you are running, so you hear about serious ones before the Arch tracker lists them. OSV is slow to answer for a kernel, so the first scan of a day can take up to about a minute longer; the answer is saved for 24 hours, so later scans that day are quick.

- **"Your Linux kernel (7.3.10) has a known security flaw: CVE-…"** (`kernel-cve:<CVE id>`). The card says whether this computer is exposed right now, in words and with a shape:
  - **■ Active exposure** (Urgent): the part of Linux the flaw is in is loaded right now. Run `omarchy update`, then restart the computer, as soon as Arch ships a kernel with the fix (the card names the version).
  - **□ Not exposed right now (module not loaded)** (Quiet): the part it is in, a kernel module such as `tls`, is not loaded. Linux can load a module by itself when a program asks for it, so still update the kernel when a fix is available.
  - **▣ Fix installed, reboot needed** (Warning): a kernel with the fix is already installed. Restart the computer to start it (`systemctl reboot`).
  - **? Exposure unknown**: OmaKeel does not know which part of Linux the flaw is in. Update the kernel when a fix is available.
- **Expected**: a flaw in a module you never use. Press **Dismiss as expected**. It comes back if it becomes urgent: the module loads and a fixed kernel is out.
- **"Developer tools and kernel could not be checked"** or **"… were checked with saved results"**: OmaKeel could not reach the public lists. Nothing was flagged because of it. See [Troubleshooting](troubleshooting.md#developer-tools-or-the-kernel-were-not-checked).

### Deep Docker security scan

These cards appear only after you turn on **Deep Docker security scan** on the **Checks** tab. It is off by default because it costs something: Trivy, a free scanner, downloads a list of known security holes (about 50 to 80 MB, at most once a day), and reading each image keeps your disk busy for a while. On a spinning hard drive you may hear it. OmaKeel reads each image at most once a day, one at a time, and for at most a few minutes per scan; images it did not reach in that time wait for the next scan. It reads at most 40 images, running containers' images first: any more are not read on any scan, and a quiet note says so. It never downloads an image and never starts, stops or changes a container.

A **CVE** is a security hole that has been published, with an id such as `CVE-2026-1111`. **Trivy** is the tool that reads your images and lists them. Install it with `sudo pacman -Syu --needed trivy` (OmaKeel shows the command and never runs it).

- **"… has known security holes: N critical, N high"** (`docker:vuln:<image id>`): software inside the image has published security holes. The **CVEs** card lists up to 300 of them, known-exploited ones first, and names the software and the version that fixes it for the 150 most serious. The numbers in the title, the level and the fix advice count every one, also past the list. **Urgent** ▲ means one of them is on the US government's list of holes attackers use right now (KEV) and a running container uses the image. **Warning** ◆ means a KEV hole in an image no container runs, or a hole with a fix in an image a running container uses. **Quiet** ● means no fix yet, or no container runs the image, and never a hole on the exploited list, which is always at least a Warning. The fix depends on the image:
  - Usually: download the newest copy (`docker pull <name>`, the command shown) and start its containers again from it, the same way as for an old image above.
  - Built on this computer: build it again, for example with `docker compose build --pull`. No download command is shown.
  - A running container pinned to one exact copy (`@sha256:` in its name): no download command is shown, because downloading again gives the same copy. Change the pin to a newer copy.
  - No fix yet: no command is shown. Check again later; the card wakes up when a fix appears.
  - If the newest copy still has the hole, its makers have not fixed it yet.
- **"… holds files that look like passwords or keys"** (Warning): Trivy found a file inside the image that looks like it holds a password, token or private key. Anyone with a copy of the image can read it. OmaKeel shows only where the file is and what kind of key it looks like, never the key. If it is a real key, change it where it is used and remove the file from the image. Public images sometimes ship harmless test keys: if so, choose **Dismiss as expected**.
- **"… is built to run as root, the all-powerful user"** (Quiet): the image does not name a normal user. Many official images work this way. Prefer a version that runs as a normal user, or start the container with `--user 1000:1000` if the program still works.
- **"… has risky build settings"** (Quiet): other settings in how the image was built go against common safety advice. They are listed under **Proof & location**.
- **"… has full control of your computer (privileged)"** (Warning): the container was started with `--privileged` (or `privileged: true` in Docker Compose). A program inside can do anything root can do on this computer. Create the container again without it, unless you really need it.
- **"… can control Docker, and through it your whole computer"** (Warning): Docker's control socket, `docker.sock`, is shared into the container. Anything that controls Docker can take over the computer. Keep it only for a Docker management tool you trust.
- **"… shares your computer's network directly (host networking)"** (Quiet): the container uses this computer's own network, so it can reach services meant to stay private on this computer. Some tools, such as home automation, need it.
- **"Trivy is not installed, so images were not checked"**: install it with the command shown, then rescan. The containers' settings were still checked.
- **"Using older vulnerability data"**: Trivy could not download today's list, so it used the older one. Check that you are online.
- **"Could not check the image …"**: that image was not read. This is never an all clear. If Trivy was only busy, the next scan tries again. Otherwise (too slow, out of room, or an answer OmaKeel could not read) the failure is remembered for a day, so a Rescan the same day does not retry it; it is tried again after that.
- **"Images waiting for the next scan"**: the scan's time ran out before these images. Rescan, or wait: each scan reads more of them.
- **"Images not checked, because OmaKeel reads at most 40"**: there are more than 40 images. Running containers' images come first. The rest are not read on any scan, so they do not wait for a later one: remove images you no longer use (`docker image prune -a`, which asks first) to bring the count down.
- **"Some Docker images were not checked"**: Docker listed images it then did not describe. Rescan; if it stays, look at `docker image ls`.
- **"Some running containers' settings were not checked"**: a running container has a name longer than 128 characters, more than 200 mounts, or more than 200 are running. Stop or rename it (`docker rename`), then rescan.
- **"Your running containers' settings could not be checked"**: Docker did not answer in time. Run `docker ps`, then rescan.
- **"The deep Docker scan could not run"**: Docker refused OmaKeel or failed, so nothing was checked by the deep scan. Fix what the Docker note says, then rescan. Earlier cards are not called fixed.
- **"CISA's exploited list could not be read"** (only with **Host CVEs** off): no image card could be marked Urgent. Go online and rescan, or switch **Host CVEs** on.

Each of these notices, except "Using older vulnerability data", means part of the scan did not happen. While one shows and nothing is urgent or a warning, the bar shows **?** and names what was not checked, never all clear.

**How do I know I'm protected?** This scan covers the software inside your Docker images and how your running containers are set up. It does not cover what programs inside a running container are doing right now (only the image they started from is read), software outside Docker (the other checks cover that), or security holes nobody has published yet. Without Trivy's separate Java data, Java programs inside images (`.jar` files) are skipped, and the card on the **Checks** tab says so. To add it, run `trivy image --download-java-db-only` yourself once; it is a much larger download, so OmaKeel never starts it. No cards means none of these known problems were found, not that nothing can go wrong.

### AI agents and MCP servers

These findings come from the files in your home folder that set up your AI agents (Claude Code, Codex, Gemini, Cursor, and others) and their MCP servers, the add-on tools an agent can start. The scanner only reads these files. Scanning never starts an agent or an MCP server.

#### Keys, hidden instructions, and risky settings

| Finding | What it means |
| --- | --- |
| `agent-plaintext-secret` | An API key or token is written in a settings file |
| `agent-credential-perms` | A login file can be read by other users on this machine |
| `agent-base-url` | An agent sends its requests, and your key, to a host that is not a known AI provider |
| `agent-injection`, `agent-hidden-unicode` | A rule or skill file tells an agent to ignore its rules or hide things, or holds invisible characters |
| `agent-risky-flag` | A setting such as `bypassPermissions` lets an agent run commands without asking you |
| `agent-config-drift` | Since you last accepted a file, it gained a risky setting: a permission that skips approval, an MCP server started by a tool such as `npx -y` or `uvx` that installs a package with no fixed version, or a new remote MCP host |

1. Read **Proof & location**. It gives the file and line, and the reason in plain words. Secret values are never shown.
2. Press **Open file** to look at the file yourself.
3. Decide:
   - **You did not add it, or you do not know what it is**: treat it as a real problem. Remove or undo the setting. Press **Copy fix prompt** or **Send to agent** if you want an agent to explain it and help.
   - **A key or a login file**: fix it, even if you put it there. Move the key out of the file, make a new key at the provider, and turn off the old one. For a login file, make it readable only by you.
   - **A setting you added on purpose**, for example `bypassPermissions`: think about what an agent could do with it on this computer, and remove it if you do not need it. If you keep it after that review, accept an `agent-config-drift` with [Pin](#pin-a-change-you-trust). The other findings cannot be pinned. A warning you reviewed and keep, such as `agent-risky-flag`, can be [dismissed as expected](#dismiss-a-finding-you-expect). A key or a login file can never be dismissed for good, only snoozed while you fix it.
4. Press **Rescan**.

#### Skill, MCP, and config drift

The three drift findings mean something changed since you last accepted it:

- `agent-skill-drift`: a skill file's content changed.
- `agent-mcp-drift`: an MCP server's command or settings changed.
- `agent-config-drift`: a config file gained a risky setting. Formatting, renamed servers, and removed settings do not count.

Drift is often expected. Agents update their own skills. Claude's cloud-synced skills, in folders under `~/.claude/skills/synced/`, change when Anthropic updates them. Updating an MCP server changes its command.

1. Read the path in the finding's title and in **Proof & location**.
2. Ask whether you, or a program you trust, changed it lately. A path under `~/.claude/skills/synced/`, a plugin update, or a server you just reconfigured is a likely cause. A likely cause is not proof that the change is safe.
3. Press **Open file**, or **Open folder**, and read it. For a skill, look for instructions you did not expect, such as sending files somewhere or running a download.
4. If you reviewed the change and trust it, press **Pin this change**. See [Pin a change you trust](#pin-a-change-you-trust).
5. If not, put the old file or command back, or remove the skill or server, then press **Rescan**.

A skill or MCP drift is a **Warning** on the first scan that sees it and **Quiet** on later scans. It stays on the board until you pin it. A config drift stays a **Warning** until you pin or snooze it.

#### Links outside your home folder

`agent-symlink-escape` (Quiet) means a link in an agent's skill folder points outside your home folder, so the files it points at can change without OmaKeel seeing them.

- **Expected**: an app you installed puts its skill in a system folder and links to it. Superwhisper links `~/.claude/skills/superwhisper` to `/opt/superwhisper/assets/agent-skill/superwhisper`. If you installed that app and trust it, you can leave the finding. It never lights the bar.
- **Unexpected**: you do not recognize the app or the folder it points at. Remove the link, or replace it with a real copy of the file you have read.

Links into Omarchy's own folder, `/usr/share/omarchy`, are expected and are never shown.

## Pin, dismiss, snooze, or fix

| Situation | What to do |
| --- | --- |
| A skill, MCP server, or config changed, and you reviewed the change and trust it | **Pin** it with **Pin this change**, so the change becomes the new normal |
| A warning or quiet finding is expected and stays that way, such as a server you run on purpose, and you want it back only if it changes | **Dismiss** it with **Dismiss as expected** |
| You understand a finding's risk and accept it for now, such as a test server you will stop next week | **Snooze** it with **Acknowledge 7d** or **Acknowledge 30d** |
| You do not know why it changed, it exposes a key, or it adds a risk you do not accept | **Fix** it: undo the change, or follow **Recommended fix** |

### Pin a change you trust

Pinning tells OmaKeel "this change is fine". It works only for AI agent drift: `agent-skill-drift`, `agent-mcp-drift`, and `agent-config-drift`.

1. Select the drift finding and review it, as in [Skill, MCP, and config drift](#skill-mcp-and-config-drift).
2. Press **Pin this change**. Under the button, the board says "Pinning…", then "Pinned. Rescanning…".
3. The board rescans by itself, and the card is gone. Other drifts stay on the board until you review and pin them too.

**Pin this change** accepts only that one skill, MCP server, or config, as it was when the board showed it. If it changed again since then, nothing is pinned, and the board says "It changed again since the board showed it. Look at the new change, then pin again." The rescan then shows the new change. A pin changes no agent file. It only updates OmaKeel's own record. If the file changes again later, OmaKeel warns again. If a file sets up the same MCP server more than once, for example under both `mcpServers` and `mcp`, its drift has no **Pin this change** button. OmaKeel cannot tell the copies apart, so remove or rename the one you do not use, then pin. See [AI agent and MCP audit](agent-audit.md#a-server-set-up-more-than-once-in-one-file).

From a terminal, the same pin for one finding is:

```bash
python3 ~/.config/omarchy/plugins/io.github.il00k.omakeel/bin/omakeel-scan agents-pin --finding 'agent:skill-drift:/home/you/.claude/skills/demo/SKILL.md'
```

Take the finding id from `omakeel-scan status`, and keep the quotes. Without `--finding`, `agents-pin` accepts everything as it is on disk right now: every skill, MCP server, and config, also changes the board does not show you. It does not rescan, so press **Rescan** afterwards. Before you run it, press **Rescan**, press the **All** filter, clear the search box, and review every drift finding, snoozed ones too.

On the board, the finding's **Recommended fix** says to press **Pin this change**, which is the safe way. The one exception is an MCP server that one file sets up more than once, for example under both `mcpServers` and `mcp`: its card has no **Pin this change**, and its **Recommended fix** says to remove or rename the copy you do not use, then pin the one you keep. Do not paste a bare `omakeel-scan agents-pin` from anywhere to pin one finding: without `--finding` it accepts every drift at once. After a normal install, a terminal does not know the short name `omakeel-scan`, so use the full path above.

### Dismiss a finding you expect

**Dismiss as expected** hides a finding until something about it changes. Use it for a warning or quiet finding you checked and expect to keep, so you do not have to acknowledge it again every 7 or 30 days.

1. Select the finding.
2. Read the caption above **Dismiss as expected**, then press it. The board says "Dismissed as expected."
3. The finding moves to the **Dismissed** filter. It stops counting toward the bar, and its row shows the hollow ○.

A dismissed finding comes back by itself, with a note on the board, when:

- it changes, for example a new program uses the port, the installed version changes, or a file gains a setting,
- a fix becomes available, or its severity changes,
- it becomes urgent, for example when a running program starts to use a package.

To bring it back yourself, select it under **Dismissed** and press **Restore finding**.

Some findings cannot be dismissed for good. For a key or password in a file, a check that cannot run, and an urgent finding, the board says why in place of the button. A drift shows **Pin this change** instead, except an MCP server that one file sets up more than once, which shows no **Pin this change** and says why:

- **A key or password in a file** (`agent-plaintext-secret`, `agent-credential-perms`): move it out of the file. You can acknowledge it for 7 or 30 days while you do.
- **A check that cannot run** (`tool-*`, such as `ss` unavailable or arch-audit failed): fix the cause, or switch the check off on the **Checks** tab if you do not need it. You can acknowledge it for 7 or 30 days meanwhile.
- **An urgent finding**: fix it, or acknowledge it for 7 or 30 days.
- **AI agent drift**: use **Pin this change** instead. If one file sets up the same MCP server more than once, remove or rename the copy you do not use first, because that card has no **Pin this change**. See [A server set up more than once in one file](agent-audit.md#a-server-set-up-more-than-once-in-one-file).

See [Snoozes](snoozes.md#dismiss-as-expected).

### Snooze a finding you accept for now

1. Select the finding.
2. Press **Acknowledge 7d** or **Acknowledge 30d**. Only these two lengths exist.
3. The finding moves to the **Snoozed** filter and stops counting toward the bar.

A snooze hides a finding. It does not make it safe. Snooze only when you understand the risk that is left and accept it.

A snooze ends early if the finding changes, for example when a fix becomes available or a new program uses a snoozed port. To end it yourself, select it under **Snoozed** and press **Un-snooze**. See [Snoozes](snoozes.md).

For a drift you reviewed and trust, pin instead. For a warning or quiet finding you expect to keep, dismiss it. A pin or a dismissal lasts until the next change, and a snooze runs out.

### Fix a change you did not expect

1. Follow **Recommended fix**, or use **Copy fix prompt** or **Send to agent** to get help from an agent.
2. For drift you did not cause, put the old file back, or remove the skill or server. Do not pin it.
3. Press **Rescan** and check that the finding is gone.

## Open and close the board

Press **Open board** on the peek card, or run:

```bash
omarchy-shell shell summon io.github.il00k.omakeel '{}'
omarchy-shell shell toggle io.github.il00k.omakeel '{}'
omarchy-shell shell hide io.github.il00k.omakeel
```

To close the board, press **Close**, press `Esc`, or click the dimmed backdrop. The board always opens on the **Findings** tab, with the **All** filter, an empty search box, and the Quick Start closed.

## Views

The board has three tabs: **Findings**, **MCP servers**, and **Checks**. Snoozed and dismissed findings are not tabs of their own. They are filters on the **Findings** tab.

### Findings

The list is on the left, and the selected finding is on the right. Host, AI agent, and opt-in findings share the one list. The shape on a row shows its level: ▲ urgent, ◆ warning, or ● quiet. ◔ means the finding is snoozed, and the hollow ○ means it is dismissed, and its subtitle starts with "Dismissed". [Scoring rules](scoring.md) explains the levels.

### MCP servers

This tab appears only when the last scan found MCP servers. It lists each server once, with the agents that use it and the number of linked findings. It shows at most 60 servers, in name order, and at most 8 agents for each server. It does not say when it leaves some out. A **Shared** badge means more than one agent uses the server. A **Drift** badge means its settings changed since you accepted them. The tab is read-only and never shows a server's command or arguments. See [AI agent and MCP audit](agent-audit.md).

### Checks

Each check has an **On** or **Off** switch and a hint that says what it reads or sends. A click changes the setting and rescans.

| Switch on the board | Key for `omakeel-scan config` | Default |
| --- | --- | --- |
| **Host CVEs** | `host_cves` | On |
| **Kernel and reboot** | `kernel` | On |
| **Firewall and ports** | `exposure` | On |
| **AI agents and MCP servers** | `agents` | On |
| **Docker containers and images** | `docker` | On |
| **Developer tools (Node.js, Python, Go and more)** | `runtimes` | On |
| **Kernel security fixes** | `kernel_cves` | On |
| **Malicious and vulnerable packages (OSV)** | `osv` | Off |
| **CVE scores and summaries (CIRCL)** | `circl` | Off |
| **Desktop alert for exploited packages** | `kev_notify` | Off |
| **Firmware updates (fwupd)** | `firmware` | Off |
| **Stale apps** | `stale_apps` | Off |
| **Newer Docker images online** | `docker_updates` | Off |
| **Deep Docker security scan** | `docker_deep` | Off |

Below the switches, the **Machine scan** card shows what the last scan checked: "Checked 4 developer tools and your running kernel (7.3.10) on …", then one line per tool (its version, how it was installed, whether it is your default, and whether a serious flaw was found), a line for the kernel, "Reboot needed to finish a kernel update" when a newer kernel waits, and "Using saved results from …" when the lists could not be reached. So a clean machine still shows that it was looked at.

With **Deep Docker security scan** on, its own card below the switches says, one line at a time, what that scan found: risky settings on running containers, images with known security holes at each level, images with files that look like keys, and anything it could not read. Each line starts with its state's shape and says it in words. It shows when images were last read, and a **How do I know I'm protected?** note on what the scan does and does not cover. See [Deep Docker security scan](#deep-docker-security-scan).

When a switched-on check needs a tool that is not installed, the tab also shows **Install a tool to enable a check**. **Copy command** copies the install command. OmaKeel never runs it. See [Opt-in intelligence](intel.md) for what each opt-in check sends.

### Display

The last card on **Checks** sets how OmaKeel looks. A click saves the choice at once and does not rescan. The chosen button starts with ✓.

| Row | Choices | Key for `omakeel-scan config` |
| --- | --- | --- |
| **Colors** | **Theme default**, **Colorblind-safe**, **High contrast** | `palette`: `theme`, `colorblind`, `contrast` |
| **Text size** | **Normal**, **Large** | `text_size`: `normal`, `large` |
| **Borders** | **Normal**, **Strong** | `borders`: `normal`, `strong` |
| **Bar icon** | **Always show**, **Hide when clear** | Omarchy's `alwaysShow` bar setting |

**Colorblind-safe** shows status in blue (all clear), amber (warning) and vermilion-magenta (urgent), never red against green. **High contrast** uses brighter colours and pure black or white text. Every palette, Theme default included, shows a shape for every status: ▲ urgent, ◆ warning, ● quiet, ◔ snoozed, ✓ all clear, ○ dismissed. The bar shows the shape before the count, such as `▲ 3`, and `?` or `…` when it cannot say or is scanning. See [Display and accessibility](board.md#display-and-accessibility).

### Snoozed

Press the **Snoozed** filter on the **Findings** tab to list the findings you acknowledged. They do not count toward the bar. The **All** filter lists them too. See [Snoozes](snoozes.md).

### Dismissed

Press the **Dismissed** filter on the **Findings** tab to list the findings you dismissed as expected. They do not count toward the bar, and the peek card leaves them out. The **All** filter lists them too. Select one and press **Restore finding** to bring it back.

## Quick Start on the board

Press **?** in the board header for a short tour inside the board. Its first line points you to [What to do with each finding](#what-to-do-with-each-finding) here. The tour covers what Urgent (▲), Warning (◆), and Quiet (●) mean, where to pick **Colorblind-safe** colours, how to move around and resize the board, what OmaKeel checks (Docker containers and images included, and the opt-in Newer Docker images online and Deep Docker security scan), and what it never does. It covers everything below the title row, so only the title, the time of the last scan and what changed since the one before, and the **?**, **Expand**, and **Close** buttons stay in view. Everything it covers is switched off while it is open, so neither the pointer nor `Tab` reaches the search box, the list, or a button under it. When it does not fit, as on a laptop screen, a scroll bar shows on its right (on its left in a right-to-left language), with a gap that keeps it off the text. The handle widens and brightens under the pointer and while you drag it, and it follows every way of scrolling. Drag the scroll bar, or scroll with the mouse wheel, two fingers on the touchpad, `j`, `k`, the arrow keys, `Page Up`, or `Page Down`. Your tab, filter, search, selection, and board size stay as they were.

**Open full Help** opens this page on the [GitHub Wiki](https://github.com/il00k/omarchy-omakeel/wiki/Help) in your browser. The address is fixed in the plugin. To close the Quick Start, press **?** again, press **Back to the board**, or press `Esc`.

## Header controls

| Control | What it does |
| --- | --- |
| **?** | Opens or closes the [Quick Start](#quick-start-on-the-board) |
| **Expand** / **Restore** | Fills the screen with a margin, or goes back to the default size |
| **Close** | Closes the board |
| **Urgent**, **Warning**, **Quiet**, **Snoozed**, and **Dismissed** tiles | Show the counts. They are not buttons |
| **System posture** | Shows the running kernel, whether a reboot is needed, the firewall state, and what the machine scan checked (**Machine scan**) |
| **Rescan** | Runs every check that is switched on. It reads "Scanning this machine" while the board is busy |
| **Host CVEs**, **Kernel and reboot**, **Firewall and ports** | Switch that check on or off, then rescan. They are the same switches as on the **Checks** tab, not filters |

The header also shows the time of the last scan, and how many findings are new or resolved since the one before. **Rescan** and the switches are disabled while the board runs a scan or a change of its own, such as a switch, a snooze, a pin, or a dismissal. A scan started elsewhere, such as from the peek card, a terminal, or the daily timer, does not disable them. If you press **Rescan** during such a scan, the board waits for it to end and then runs its own.

### Filters and search

On the **Findings** tab, the filters are **All**, **Urgent**, **Warning**, **Quiet**, **Snoozed**, and **Dismissed**, each with its count. The search box narrows the current filter. It matches package names, versions, severities, CVE ids, ports, processes, containers, Docker image names, agents, OWASP tags, MCP servers, hosts, and finding ids.

## Actions on a finding

A button appears only when it applies to the selected finding. The copy buttons need `wl-copy` from `wl-clipboard`.

| Button | Card | What it does |
| --- | --- | --- |
| **Copy proof** | **Proof & location** | Copies the proof snippet |
| **Open folder** / **Open file** | **Proof & location** | Opens the folder, or a text or config file that is not executable. OmaKeel checks the path again when you click |
| **Copy path** | **Proof & location** | Copies the local path |
| **Copy fix** | **Recommended fix** | Copies the fix command. A click on the command itself does the same. OmaKeel never runs it |
| **Copy fix prompt** | **Recommended fix** | Copies a Markdown prompt for the agent you pick under **Prompt for**: T3 Code, Claude Code, Codex, Gemini, or Grok. The proof snippet is left out |
| **Send to agent** | **Recommended fix** | Asks you to confirm, then opens your default agent with the finding |
| **Acknowledge 7d** / **Acknowledge 30d** | Below the cards | Snoozes the finding for 7 or 30 days. It can wake early if the finding changes |
| **Un-snooze** | Below the cards | Replaces the two **Acknowledge** buttons on a snoozed finding, and ends the snooze |
| **Pin this change** | Below the cards | On AI agent drift only. Accepts this one change and rescans. See [Pin a change you trust](#pin-a-change-you-trust) |
| **Dismiss as expected** | Below the cards | Hides the finding until it changes. Not offered for a key or password in a file, for drift, for a check that cannot run, or for urgent findings. See [Dismiss a finding you expect](#dismiss-a-finding-you-expect) |
| **Restore finding** | Below the cards | Replaces the other buttons on a dismissed finding, and shows it again |

Under these buttons, the board says what the last pin, dismissal, or restore did, in words: for example "Pinning…", "Dismissed as expected.", "Restored.", or "Could not pin:" followed by the reason.

In the **CVEs** card, a CVE id and **Arch Security Tracker** both open the Arch page for that CVE. **NVD** opens its NVD page. For a CVE in a developer tool, the kernel, or a Docker image there is no Arch link: the id and **NVD** both open NVD. An underlined OWASP tag opens its reference page.

### Send to agent

1. Press **Send to agent**. The board reads your default agent from Omarchy and shows which agent it will launch. Nothing has launched yet.
2. Press **Launch**, followed by the agent's name, to open the agent in a terminal. Press **Cancel** to send nothing.
3. Review what the agent proposes, apply the fix, then press **Rescan**. Sending a finding does not mark it fixed.

The prompt asks the agent to explain the risk and to ask before it changes a file or runs a command. That is a request, not a guard. The agent runs with its own configured tool permissions, apart from a read-only or plan mode that OmaKeel turns on where the agent supports one. [The board](board.md#send-to-agent) lists the flag for each agent.

If you select another finding or close the board before you confirm, the confirmation is dropped.

## Keyboard and mouse

### Keyboard

| Key | Where | What it does |
| --- | --- | --- |
| `j` or `Down` | **Findings** tab | Selects the next finding. After the last one it goes to the first |
| `k` or `Up` | **Findings** tab | Selects the previous finding. Before the first one it goes to the last |
| `Down` and `Up` | Search box | Still move through the findings |
| `j` and `k` | Search box | Type the letters. Click a finding to leave the search box |
| `Page Down`, `Page Up` | **Findings** tab, also in the search box | Scroll the selected finding's detail by a page, down to its fix and buttons |
| `Shift+Down`, `Shift+Up` | **Findings** tab, also in the search box | Scroll the selected finding's detail by a line |
| `j`, `k`, `Down`, `Up` | **MCP servers** and **Checks** tabs | Scroll the tab by a line |
| `Page Down`, `Page Up` | **MCP servers** and **Checks** tabs | Scroll the tab by a page |
| `F11` | Anywhere on the board | Same as **Expand** or **Restore** |
| `j`, `k`, `Down`, `Up` | Quick Start open | Scroll the Quick Start by a line |
| `Page Down`, `Page Up` | Quick Start open | Scroll the Quick Start by a page |
| `Esc` | Quick Start open | Closes the Quick Start and leaves the board open |
| `Esc` | Anywhere else on the board, also in the search box | Closes the board |
| `Tab`, `Shift+Tab` | Anywhere on the board | Moves to the next or previous button, link, OWASP chip, fix command box, or the grip, and draws a ring around it |
| `Enter`, `Space` | On the focused item | Presses it. On the grip, returns the board to the default size |

The focus ring shows only after you press `Tab`. A click with the pointer hides it again, while `Enter` or `Space` keeps it, even with the pointer resting on the button. On the **MCP servers** and **Checks** tabs, and while the Quick Start is open, `j`, `k`, and the arrow keys do not move the findings list. They scroll the tab or the Quick Start instead, and while the Quick Start is open `Tab` does not reach the search box under it.

### Mouse

| Action | What it does |
| --- | --- |
| Click the bar shield | Opens or closes the peek card |
| Click outside the peek card | Closes it |
| Click a finding | Selects it, and moves the keyboard from the search box to the list |
| Click the dimmed backdrop | Closes the board |
| Drag the grip in the bottom-right corner | Resizes the board. See [Board size](#board-size) |
| Double-click the grip | Returns the board to the default size and clears the saved size |
| Wheel or two-finger scroll over a pane | Scrolls the findings list, the finding's detail, a tab, or the Quick Start |
| Drag a scroll bar | Scrolls its pane. A bar shows on every pane with more than fits |

### Board size

The board opens at up to 980×680. Use **Expand** or `F11` to make it larger, or drag the grip in the bottom-right corner (bottom-left in a right-to-left language). The board remembers the size you drag it to and whether it was expanded, also after the shell restarts. Double-click the grip to return to the default size. You can also set the size from a terminal, as shown below. See [board.md](board.md#board-size) for the details.

## Command line

The scanner is `bin/omakeel-scan` in the plugin folder. Go to that folder first:

```bash
cd ~/.config/omarchy/plugins/io.github.il00k.omakeel
python3 bin/omakeel-scan status
```

The other commands run the same way:

```bash
python3 bin/omakeel-scan scan                              # scan now and write latest.json
python3 bin/omakeel-scan scan --json                       # scan, and print the result as JSON
python3 bin/omakeel-scan scan --if-missing                 # scan only when there is no scan yet
python3 bin/omakeel-scan status                            # show the last scan and the finding ids
python3 bin/omakeel-scan status --json                     # print the last scan as JSON
python3 bin/omakeel-scan snooze exposure:tcp:9000 --days 7 # hide one finding for 7 or 30 days
python3 bin/omakeel-scan unsnooze exposure:tcp:9000        # show a snoozed or dismissed finding again
python3 bin/omakeel-scan dismiss exposure:tcp:9000         # hide one expected finding until it changes
python3 bin/omakeel-scan config                            # show the check switches
python3 bin/omakeel-scan config --set kernel=off           # switch a check on or off
python3 bin/omakeel-scan config --set docker=off           # stop checking Docker containers and images
python3 bin/omakeel-scan config --set runtimes=off         # stop checking developer tools (Node.js, Go, ...)
python3 bin/omakeel-scan config --set kernel_cves=off      # stop checking the running kernel for known flaws
python3 bin/omakeel-scan config --set docker_deep=on       # turn on the opt-in deep Docker security scan
python3 bin/omakeel-scan config --set board_width=1200 --set board_height=800  # save a board size in pixels
python3 bin/omakeel-scan config --set board_width=default  # go back to the default width
python3 bin/omakeel-scan config --set board_expanded=on    # open the board expanded
python3 bin/omakeel-scan agents-pin                        # accept the current MCP servers, skills and risky settings
python3 bin/omakeel-scan agents-pin --finding ID           # accept one drift the board shows, then rescan (not if refused: exit 2, 3 or 4)
python3 bin/omakeel-scan read-latest                       # print latest.json, for the bar and the board
python3 bin/omakeel-scan open-check -- /etc/pacman.conf    # print the folder or text file that is safe to open
python3 bin/omakeel-scan --help                            # list the commands
```

- `exposure:tcp:9000` is an example. Take a real finding id from `status`.
- `--days` accepts only `7` or `30`.
- `unsnooze` does not check that the finding id exists. An unknown id also exits with `0`.
- `config --set` and `agents-pin` without `--finding` do not rescan. Run `scan` afterwards to update the bar and the board. `agents-pin --finding` rescans by itself after it pins (exit `0`) or finds the drift changed (exit `5`), but not when it refuses with exit `2` (not a drift), `3` (no scan yet) or `4` (a server set up more than once). That rescan is a full scan: it can also rewrite `agents-baseline.json` for a server or skill the baseline does not know yet, or the settings of a pending config, also after exit `5`, and refresh the KEV and opt-in caches. See [AI agent and MCP audit](agent-audit.md#drift-and-the-pin-workflow). `dismiss` rescans by itself whenever it gets past its first checks.
- `open-check` only prints the answer. It opens nothing.
- Add `--help` after a command to see its options, for example `python3 bin/omakeel-scan snooze --help`.

| Exit code | Meaning |
| --- | --- |
| `0` | The command worked. A scan that finds problems also exits with `0` |
| `2` | `snooze` or `dismiss` got a finding id that is not in the last scan, `agents-pin --finding` got an id that is not a drift in the last scan (with or without `--expect`; nothing rescanned), `agents-pin --expect` came without `--finding`, `config --set` got an unknown switch or an invalid value, or a command or option is not valid |
| `3` | There is no scan yet |
| `4` | `read-latest` refused the file, `open-check` found nothing safe to open, `dismiss` refused a finding that cannot be dismissed for good, or `agents-pin --finding` refused an MCP server that the file sets up more than once. Nothing was written and nothing rescanned |
| `5` | `agents-pin --finding` pinned nothing, because the drift changed since the last scan (or, with `--expect`, since the card the board showed); it still rescanned. Or `dismiss` dismissed nothing: with `--expect`, the finding changed since the card the board showed, or its own rescan found it changed since the last scan |

## Files

| Path | What it holds |
| --- | --- |
| `~/.local/state/omakeel/latest.json` | The last scan |
| `~/.local/state/omakeel/snoozes.json` | Your snoozes and dismissals |
| `~/.config/omakeel/config.json` | The check switches, the board size, and the Display choices |

If you set `XDG_STATE_HOME` or `XDG_CONFIG_HOME`, OmaKeel uses those folders instead.

## More help

- [Troubleshooting](troubleshooting.md): what the card and board messages mean and how to fix them
- [Installation](installation.md): requirements, the daily timer, the pacman hook, updating, and removing
- [Scoring rules](scoring.md): what each level means and why
- [AI agent and MCP audit](agent-audit.md): what is read, and the pinned baseline
- [Opt-in intelligence](intel.md): the seven checks that are off by default
- [The board](board.md): how the board works in detail
- [Snoozes](snoozes.md): when a snooze or a dismissal wakes early
- [Architecture](architecture.md): the scanner, the bar widget, the board, and the data files
- [GitHub Wiki](https://github.com/il00k/omarchy-omakeel/wiki): the same topics as wiki pages
- [Issues](https://github.com/il00k/omarchy-omakeel/issues): report a problem
