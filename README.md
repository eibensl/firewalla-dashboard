# Firewalla Dashboard

A home-network dashboard for a Firewalla router. It runs on your own NAS (in Docker) or on a Windows PC, and shows what your network is doing: outages, devices, traffic, rules, alarms and more. It only **reads** your router: it can't change any setting there.

**The manual** (every page explained, with pictures): [docs/manual-light.pdf](docs/manual-light.pdf) (light pictures, 18 MB) or [docs/manual-scifi.pdf](docs/manual-scifi.pdf) (Sci-Fi pictures, 79 MB). New to it? Start with the 8-page [Getting Started guide](docs/getting-started.pdf). The names, addresses and accounts in it are stand-ins from an example home network. For installing, updating and looking after it, follow this guide.

> Written and owned by Stacy Eiben (copyright 2026). Free for your own personal use, and you may change it, but it may not be sold or used to make money without the author's permission: see [LICENSE](LICENSE). It comes as it is, with no warranty and no promise of support. You use it at your own risk. Not made by, approved by or linked to Firewalla Inc.; "Firewalla" is their trademark. Your keys and passwords stay on your own NAS and are never sent to the author. It has no login: keep it on your home network and never forward a port to it (see [Security and Privacy](#security-and-privacy)).

---

## Which One Is for You?

There are two separate ways to install it. Choose one before you start:

| You Have | Follow |
|---|---|
| A **NAS**, or another machine that is always on and runs **Docker** (for example a Proxmox server) | The NAS steps below, from [What You Need](#what-you-need) to [Step 5](#step-5-open-the-setup-page-and-follow-it). They install it on a **Synology NAS** with Container Manager in about 30 minutes, most of it waiting. On Proxmox, see [Running It on Proxmox](#running-it-on-proxmox-untested). |
| A **Windows 11 PC** that can stay on | [Install on Windows 11](#install-on-windows-11): download the Windows installer from the release page and run it. No Docker. |

They are two different installs, not one installer that offers both: the Windows installer only runs on Windows, and the NAS install needs Docker. Both end at the dashboard's own guided setup page, and from there everything is the same.

---

## What You Need

*(For a NAS. On a Windows PC, see [Install on Windows 11](#install-on-windows-11).)*

* A **Firewalla Gold or Purple** (Gold Pro, Gold Plus, Gold SE, Gold, Purple, Purple SE) running in **Router mode**.
* The **Firewalla app** on your phone, signed in as the box's owner.
* A **Synology NAS** with DSM 7.2 or later that can run **Container Manager** (most Plus models; check Package Center), on a network your Firewalla manages, with about **2 GB of free memory**. On **Proxmox** instead, see [Running It on Proxmox](#running-it-on-proxmox-untested).
* A computer on the same network, with a web browser.
* Optional:
  * **Firewalla MSP**, for your target lists in the rule pop-ups; it is required to read target-list contents for the **Show Me How** function, which gives detailed instructions for adding or removing client access based on your existing rules and groups. You add its address and a read-only token in setup step 4 or later in the dashboard's **Settings › Firewalla MSP**.
  * An **email account** (Gmail, iCloud Mail, Yahoo Mail or another provider) that can make an **app password**, for the daily digest and alerts by email. See [Email Alerts and App Passwords](#email-alerts-and-app-passwords).
  * An **Anthropic API key** with a little credit, for Ask Claude (about $5 to $20 a month). See [Ask Claude and the Anthropic API Key](#ask-claude-and-the-anthropic-api-key).

---

## Before You Start

### Give the NAS a Fixed Address

The dashboard's key on your router only works from the NAS's own address, so that address must never change.

1. Open the **Firewalla app** and tap your box.
2. Tap **Devices** and find your NAS in the list.
3. Tap it, then tap its **IP address**, choose **Reserved** and keep the address it has now. (Keeping its current address means nothing changes; a different address would only take effect after the NAS's next restart.)
4. Note that address (for example `192.168.1.40`): you open the dashboard with it.

### Make Sure the NAS Isn't in Quarantine

If **New Device Quarantine** is on and the NAS is new to your network, Firewalla may have put it in the **Quarantine** group, which blocks the internet and your other networks. Container Manager then can't download what it needs, and the dashboard can't reach the router. In the Firewalla app, move the NAS into a group that can reach the internet and the router.

---

## Step 1: Install Container Manager

1. On the NAS, open **Package Center**.
2. Search for **Container Manager** and click **Install**.
3. When it asks for a shared folder for Docker, accept **docker** (it is created for you), or pick another one.

If Container Manager is already installed, go on to step 2.

> **Which shared folder?** Any shared folder works, for example `docker` or one you make (**Control Panel › Shared Folder › Create**). Use one that **isn't** the destination of a Snapshot Replication or backup from another NAS: a replica folder is read-only and is overwritten by the next replication. This guide says `docker`; use your folder's name instead if it differs.

---

## Step 2: Put the Dashboard's Files on the NAS

### Get the Files

1. On your computer, open the dashboard's page on GitHub.
2. Click the green **Code** button, then **Download ZIP**.
3. Find the downloaded ZIP (usually in **Downloads**), right-click it and choose **Extract All** (Mac: double-click it).
4. Inside is a folder named **firewalla-dashboard-main**. That is the dashboard.

### Copy Them to the NAS

1. Open **File Station** on the NAS and go to your shared folder (for example **docker**).
2. Drag the **firewalla-dashboard-main** folder from your computer into the File Station window to upload it, or copy it over the network with File Explorer (`\\NAS-ADDRESS\docker`).
3. Rename it **firewalla-dashboard**. Check that `compose.yaml` sits directly inside it (not in a folder below it).
4. Inside **firewalla-dashboard**, create three empty folders: **config**, **data** and **logs**.

The folder should now look like this:

```
docker/firewalla-dashboard/
    app/  claude-worker/  router/  config/  data/  logs/
    compose.yaml  compose.build.yaml  Dockerfile  requirements.txt
    start-dashboard.sh  settings.env.example  .env.example  README.md  LICENSE
```

The dashboard itself comes ready-made from GitHub (for Intel/AMD and ARM machines): the project only needs `compose.yaml` and the three empty folders. The other files are there for anyone who wants to build it themselves.

If you copy the files from another copy of the dashboard instead, **leave out** its folders `config`, `data` and `logs` and its file `.env`: those belong to the other copy.

**Two copies on one NAS?** Copy `.env.example` to `.env` in the second copy's folder and give it its own `CONTAINER_PREFIX` and `PORT` (for example `PORT=8181`).

---

## Step 3: Create the Project in Container Manager

1. Open **Container Manager** and click **Project** on the left.
2. Click **Create**.
3. **Project name:** `firewalla-dashboard`.
4. **Path:** click **Set Path** and choose **docker › firewalla-dashboard** (your shared folder › firewalla-dashboard).
5. **Source:** it says it found the compose file; choose **Use the existing compose file** (the wording may differ slightly by DSM version).
6. Click **Next**. Leave **Web portal** off and click **Next** again.
7. Tick **Start the project once it is created** and click **Done**.

The first start downloads the dashboard's two ready-made images: allow **2 to 5 minutes**. When the project shows **Running** with two containers (`firewalla-dashboard` and `firewalla-dashboard-claude`), go on.

---

## Step 4: Find the Setup Code

The setup page asks for a code, so nobody else on your network can change your keys. A new code is made each time the dashboard starts.

1. In **Container Manager**, click **Container** on the left.
2. Click **firewalla-dashboard**, then **Log** (in the container's details).
3. Find the line `SETUP CODE for this start: XXXX-XXXX-XXXX` and note the code.

Or: in **File Station**, open **docker › firewalla-dashboard › config › setup_code.txt**.

---

## Step 5: Open the Setup Page and Follow It

1. On your computer, open a browser and go to **http://NAS-ADDRESS:8180/setup** (for example `http://192.168.1.40:8180/setup`).
2. Type the setup code.
3. Follow the steps on the page. Each one is checked before you go on:
   1. **Your Network:** a name, your time zone, your router's address and model.
   2. **Router Access:** turn SSH on in the Firewalla app and paste its password once. The dashboard makes its own key, which can only read your router through a read-only filter, and then forgets the password.
   3. **Checks Before Use:** router mode and New Device Quarantine.
   4. **Firewalla MSP** (optional).
   5. **Email Alerts** (optional): see below.
   6. **Ask Claude** (optional): see below.
   7. **Done:** the dashboard restarts with your settings.
4. Bookmark **http://NAS-ADDRESS:8180/next**: that is your dashboard.

**Keep SSH turned on** in the Firewalla app. If it is turned off, the dashboard stops until it is on again.

You can skip the optional steps and come back to them any time (see [Changing Settings Later](#changing-settings-later)).

---

## Install on Windows 11

The dashboard can run on a Windows PC instead of a NAS: no Docker, nothing else to install. It runs in the background whenever the PC is on, even before anyone signs in, and you open it in your web browser. It only **reads** your router, exactly as on a NAS.

### What You Need

* A **Firewalla Gold or Purple** in **Router mode**, and the **Firewalla app** on your phone, signed in as the box's owner.
* **SSH turned on** in the Firewalla app: **Settings › Advanced › Configurations › SSH Console**. Keep it on: if it is turned off, the dashboard stops until it is on again.
* A PC with **Windows 11**, 64-bit, that **stays on and awake**: the dashboard watches your network only while the PC runs. (The installer also runs on Windows 10 version 22H2.) You need an administrator account to install it.
* **Windows' OpenSSH Client.** Most PCs have it. If yours doesn't, the installer says so; add it in **Settings › System › Optional features › View features**, search for **OpenSSH Client**, tick it and click **Next**, then **Add**.
* A **fixed address** for the PC: in the Firewalla app, tap **Devices**, find the PC, tap its **IP address** and choose **Reserved**. The dashboard's key on your router works only from that address.
* A few GB of free space on the drive that holds `C:\ProgramData` (the program takes about 100 MB; the rest is room for its history), and **1 GB** of free memory.
* The optional extras are the same as on a NAS (MSP, email, Ask Claude): you add them later in the dashboard. The installer asks for no keys or passwords.

### Download

1. On the dashboard's GitHub page, click **Releases** (on the right), then the newest release.
2. Under **Assets**, download **FirewallaDashboard-Setup-*version*.exe**.

### Run the Installer

1. Double-click the downloaded file. (If your browser warns about the download first, choose **Keep**.)
2. **"Windows protected your PC"**: the installer isn't signed with a paid certificate, so Windows doesn't know it yet. Click **More info**, check that it says **FirewallaDashboard-Setup**, then click **Run anyway**.
3. Windows asks whether to let it make changes to your device: click **Yes**.

The installer's pages:

1. **Welcome** and **License Agreement**: what it is, and the licence (free for personal use, you may change it, not to be sold or used to make money without the author's permission; as it is, no warranty). Choose **I accept** and **Next**.
2. **What You Need**: the list above. It tells you first if the OpenSSH Client is missing; you can go on and add it before the setup.
3. **Select Destination Location**: leave it as it is (`C:\Program Files\Firewalla Dashboard`). Only the program goes there: your settings, keys and history are always kept in this PC's ProgramData folder (`C:\ProgramData\Firewalla Dashboard`), whatever folder you choose. A folder of its own is needed: the installer replaces what is in it.
4. **Who May Open It**:
   * **Only this PC**: the dashboard opens only in a browser on this PC. Nothing in Windows Firewall changes.
   * **This PC and other devices on my home network**: phones, tablets and other computers on your network can open it too. The installer adds **one** Windows Firewall rule, named **Firewalla Dashboard**, for the dashboard's port, only for devices on your own network (never the internet) and only while Windows treats the network as **Private** (it says so if it isn't). Never forward a port to it on your router: it has no login.
5. **Port**: **8180** is offered. If the installer says it is in use, type another number from 1024 to 65535 (for example 8181 or 8280) and remember it: it is part of the address.
6. **Keep This PC Awake**: tick **Keep this PC awake while it is plugged in** and the dashboard asks Windows not to let the PC sleep while it is plugged in. Off unless you tick it. The screen still turns off, on battery the PC still sleeps as before, and Windows' own sleep settings aren't changed. Change it any time on the dashboard's **Settings** page, in the **Keep This PC Awake** box.
7. **Ready to Install** shows your choices; click **Install**. It copies the program, starts the dashboard and waits until it answers (up to a minute).
8. **Finish**: it shows the dashboard's address and the **setup code**. Leave **Open the dashboard now** ticked and click **Finish**.

### Set It Up

The dashboard opens at **http://localhost:8180/next** (with your port) and shows its setup page. Type the setup code from the last page and follow the steps, as in [Step 5](#step-5-open-the-setup-page-and-follow-it). From another device on your network (if you allowed that), the address is **http://PC-NAME:8180/next** or **http://PC-ADDRESS:8180/next**.

A new setup code is made each time the dashboard starts: **Start menu › Firewalla Dashboard › Show the Setup Code**.

On Windows the dashboard uses the PC's own time zone: set it to your router's in **Settings › Time & language**.

### The Start Menu

**Start menu › Firewalla Dashboard**:

* **Open Firewalla Dashboard**: the dashboard in your browser.
* **Start Firewalla Dashboard** and **Stop Firewalla Dashboard**: they ask for an administrator. Stopped, it stays stopped until you start it again or Windows restarts.
* **Show the Setup Code**: asks for an administrator.
* **Open the Log Folder**: the dashboard's logs. If Windows says you don't have permission, click **Continue** (an administrator account is needed).
* **Uninstall Firewalla Dashboard**.

### Where Its Files Are

* **The program**: `C:\Program Files\Firewalla Dashboard` (or the folder you chose). An update replaces it completely.
* **This copy's own files**: `C:\ProgramData\Firewalla Dashboard`, the same folders as on a NAS:
  * `config`: the router key, your other keys and passwords, `settings.env`, the setup code, and `windows.env` (the port and who may open it).
  * `data`: the database and history.
  * `logs`: `dashboard.log` (everything the dashboard does) and `FirewallaDashboard.wrapper.log` (the Windows service starting and stopping).

  Only administrators (and Windows itself) can open this folder: it holds your keys. File Explorer asks you to click **Continue**. To edit `settings.env`, open Notepad with **Run as administrator**, then open the file; after changing it, stop and start the dashboard.

The dashboard runs as a Windows service named **Firewalla Dashboard**, under Windows' own low-rights account **Local Service**, not as you.

### Updating on Windows

1. Download the newer installer (see [Download](#download)) and run it over the installed one.
2. Its Welcome page says **Update the Firewalla Dashboard**: it updates the copy where it is, and offers your earlier answers (who may open it, the port), which you can change. It stops the dashboard, replaces the program and starts it again.

Your settings, keys and history stay.

**Moving it to another folder:** uninstall it (choose **No** when it asks whether to delete the settings), then install it again in the new folder. It finds its settings, keys and history again.

### Removing It From Windows

1. **Settings › Apps › Installed apps › Firewalla Dashboard › Uninstall** (or **Start menu › Firewalla Dashboard › Uninstall Firewalla Dashboard**).
2. It stops and removes the dashboard's service and its Windows Firewall rule, then asks: **Also delete this copy's settings, keys and history?**
   * **No** (the default): they stay in `C:\ProgramData\Firewalla Dashboard`, and a new install uses them again.
   * **Yes**: that folder is deleted too. This can't be undone.
3. Uninstalling never touches your router. Its last message gives the end of this copy's key line on the router (`firewalla-dashboard-shared-` and this copy's ID): **note it before you click OK**. (If you didn't, the router steps show how to find it.) The key line and the read-only filter stay on the router: remove the key as in [Remove Its Key From the Router](#3-remove-its-key-from-the-router), using that ID, and the filter there too only if no other copy of the dashboard watches this router. (If you kept the files, the ID is also in `C:\ProgramData\Firewalla Dashboard\config\copy_id`.) Then tidy up your accounts as in [step 4](#4-tidy-up-your-accounts-if-you-made-them).

Keep This PC Awake ends with the dashboard: there is nothing to put back. (Only the 1.5 installer changed Windows' own sleep setting, to **Never** when plugged in, when its box was ticked; uninstalling doesn't put that back: change it in Windows' **Settings › System › Power & battery › Screen, sleep & hibernate timeouts** if you like.)

> **Known limit:** if you uninstall with **Yes** (settings deleted) and install again, the new copy makes a new key with a new ID. The old copy's key line stays on the router, unused, until you remove it as in step 3 above.

The whole removal, router and accounts included, is laid out in [Removing It](#removing-it).

### If Something Goes Wrong (Windows)

* **The installer says the dashboard didn't answer**: open the log (**Start menu › Firewalla Dashboard › Open the Log Folder**, then `dashboard.log`) and look at the last lines. **Start Firewalla Dashboard** tries again.
* **Other devices can't open it**: check that you chose **This PC and other devices** (run the installer again to change it), that Windows treats your network as **Private** (**Settings › Network & internet › Wi-Fi** or **Ethernet** › your network › **Network profile type**), and that you use the PC's name or address, not `localhost`.
* **It stops when the PC sleeps**: turn on **Keep This PC Awake** on the dashboard's **Settings** page, or change Windows' sleep setting yourself.
* **The router connection waits**: the log says so when Windows' OpenSSH Client is missing; add it (see [What You Need](#what-you-need-1)), then stop and start the dashboard.

---

## Email Alerts and App Passwords

The dashboard can email you a short digest each morning and alerts when something needs you. It sends them **from** one of your email accounts; they can go **to** any address.

It needs an **app password from your email provider**, never your normal email password. An app password is a separate password your provider (Google, Apple, Yahoo...) makes for one outside app such as this dashboard. It only lets that app send email, and you can delete it in your email account at any time without changing your normal password.

| Provider | Where To Make the App Password |
|---|---|
| **Gmail** | Turn on 2-Step Verification (Google Account › Security), then **myaccount.google.com/apppasswords**: name it "Firewalla Dashboard", click Create, copy the 16 letters. |
| **iCloud Mail** | Turn on two-factor authentication, then **account.apple.com › Sign-In and Security › App-Specific Passwords**: click +, name it, copy the password (like `abcd-efgh-ijkl-mnop`). |
| **Yahoo Mail** | **login.yahoo.com › Account Info › Account Security › Generate app password**: name it, copy the 16 letters. |
| **Another provider** | Look in your account's security settings for "app password" (or "app-specific" / "third-party app password"), and in its help pages for the outgoing mail (SMTP) server and port (465 or 587). |

The setup page's step 5 asks for your provider, your email address, the app password and where the emails should go, then sends a test email. To change it later, the dashboard's **Settings › Setup › Email Alerts** opens that step. (Menu names come from each provider's help pages and may differ slightly on your screen.)

---

## Ask Claude and the Anthropic API Key

The dashboard works fully without this. With it, **Claude**, Anthropic's AI, explains what the dashboard finds, in plain words.

### What It Gives You

* **Ask buttons** on findings (new connections, alarms, internet patterns, equipment problems): what happened, the likely reason, and which choice Claude would make.
* **Questions page:** ask anything about your network, with follow-up questions.
* **Hourly check:** new findings are explained ahead of time, so the answer is often already there.
* **Daily digest:** a short summary of the day each morning (by email too, if you set up email).
* **Nightly review** of the choices you made, flagging any that look out of date.

Claude only reads the facts the dashboard hands it and writes text back. It can't change anything on your router or network, and it doesn't browse or run anything.

### What an API Key Is

An **API key** lets an app (this dashboard) use Claude on your account, paid by use. It comes from the **Claude Console** (console.anthropic.com), Anthropic's site for developers, which is separate from the claude.ai chat app.

A Claude **Pro or Max subscription doesn't cover this**, and its sign-in can't be used here: Anthropic's terms don't allow other apps to use a subscription. The Console account is separate and paid by use.

### What It Costs

* You pay only for what is used: each answer costs about **2 to 5 cents**. (Anthropic charges by "tokens", pieces of words: for Claude Sonnet, $2 per million tokens read and $10 per million written.)
* A home network typically costs **about $5 to $20 a month**.
* Choose **Claude Haiku** in the setup page's step 6 to pay **about a twentieth** of that ($0.10 per million tokens read, $0.50 written). Its answers are shorter and less careful, but fine for everyday questions. Claude Sonnet is the default.
* The dashboard's own daily limits (40 Ask Now questions and 24 hourly checks) keep it under **about $60 a month** even when used a lot.
* You buy credit ahead (prepaid), and the **monthly spend limit** you set in the Console is a hard cap. When the credit or limit runs out, Claude simply stops answering; the rest of the dashboard carries on.
* The dashboard's **Settings** page shows an estimate of each day's cost; the Console shows the real bill.

### How To Get Your Key

1. Go to **console.anthropic.com** and make an account (or sign in).
2. Open **Billing**, add a card and buy some credit, for example $10.
3. Open **Limits** and set a monthly spend limit, for example $20.
4. Open **API Keys**, click **Create Key**, name it "Dashboard" and copy it. It is shown only once: if you lose it, delete it and make a new one.
5. Paste it in the setup page's step 6 and click **Save**, or later in the dashboard's **Settings › Ask Claude** and click **Check and Save**. The dashboard checks it with Anthropic (free) and tells you if it works.

Keep the key private, like a password: it is saved only on your NAS (or PC). To stop Claude at any time, click **Remove Claude** in **Settings › Ask Claude**, or delete the key in the Console.

Without a key (never added, or removed), every Ask button is greyed out and nothing is asked or counted; Dashboard Health shows Claude as **N/A**, and nothing turns yellow or red. The daily digest is still written and emailed, without Claude, and says so. If a key you added stops working for 10 minutes (refused, or the credit or monthly limit used up), Status turns red with **Claude Is Disconnected** and why, until it works again, you remove it, or you click **Acknowledge** in Needs You.

---

## Security and Privacy

### Keep It on Your Home Network

* The dashboard has **no login** and uses plain **http** (not https). Anyone who can reach the NAS on port **8180** can see every page and press its buttons (Ask Claude, test emails, acknowledging and deciding items).
* Open it only from your own network. **Never forward a port to it** in Firewalla, and don't publish it through Synology QuickConnect, a reverse proxy or a DDNS name. Away from home, connect to your network with Firewalla's **VPN Server** first, then open it as usual.
* If others use your network (guests, housemates, children's devices), keep them on a network or group that can't reach the NAS, or block port 8180 to the NAS for them with a Firewalla rule.
* The setup page also needs the **setup code**, which changes at every start and is shown only in the container's log and `config/setup_code.txt` (on Windows, to an administrator: **Start menu › Firewalla Dashboard › Show the Setup Code**). Firewalla MSP and Ask Claude can be changed on the Settings page without it: their tokens and keys are checked with their service and never shown back.
* Built in: the dashboard answers only when opened by an IP address or a local name (other names are refused, so a web page can't reach it through a borrowed name); its buttons refuse clicks sent by other websites open in your browser; both containers run with every special Linux power removed, their program files read-only and their memory capped; the Claude worker has no port at all.

### What It Can Do to Your Router

* **Read only.** Setup installs a small read-only filter on the router and a key of the dashboard's own that works only from the NAS's address and only through that filter. The router password you type in setup is used for that one login and never saved.
* To take its access away, see [Removing It](#removing-it), step 3.

### Your Keys and Passwords

* They are kept only in the `config` folder on your NAS (on Windows, `C:\ProgramData\Firewalla Dashboard\config`): the router key, the MSP token, the email app password and the Anthropic API key. They are never sent to the author, and `config` is never part of a download or an update.
* Treat that folder like a password: in DSM, give the `docker` shared folder to administrators only, and leave `config` out of anything you share or post when asking for help.
* Use the narrowest keys you can: an email **app password** (not your normal password), and an Anthropic key with a **monthly spend limit**. The dashboard only ever reads with the MSP token. Each can be deleted at its provider at any time, which stops it at once.

### What Stays on Your NAS

* Everything the dashboard records (your clients' names and addresses, their traffic, alarms, your decisions and notes) stays in the `data` folder on your NAS. How long each kind is kept is in the manual, section 2.5.
* It sends no usage statistics and doesn't check in with the author or anyone else.
* What it contacts: your **router** (read only); **Firewalla MSP**, if you added a token (read only); the three **lists** under Credits, downloaded every 30 days (only the download itself, nothing about your network); **Google, Cloudflare and Quad9**, to check the internet works (a ping or a web request, nothing about your network); and your **email provider**, for the alerts and digest you turn on.

### What Leaves Your NAS

* **Emails:** the alerts and the daily digest you turn on name your clients and what happened. They go through your email provider to the address you set.
* **Claude**, only if you add an API key: the facts about one item at a time, as text (client names and addresses, ports, rule names, counts, and your own notes and Knowledge Base entries about it). Never your keys or passwords, and never the whole traffic history. This happens when you press an Ask button or ask a question, and also by itself: the hourly check, the daily digest, the nightly review and a first look at each new blocked-traffic pattern.
* What is sent to Claude goes to Anthropic over an encrypted connection, under the terms of your Claude Console account. Anthropic's terms for API keys say it doesn't train its models on what you send; how long it keeps it is in Anthropic's privacy policy. The answers are kept on your NAS for 30 days.
* To send nothing to Claude, don't add a key, or delete it in the Console. To send no emails, leave email unset.

---

## Changing Settings Later

* **Firewalla MSP** and **Ask Claude**: change or remove them on the dashboard's **Settings** page, in their own boxes: type the new address and token, or the new API key, and click **Check and Save** (checked with MSP or Anthropic first), or click **Remove MSP** / **Remove Claude**. No setup code is needed, and it takes effect at once. If a set-up MSP stops answering, Status turns red with **Firewalla MSP Is Disconnected** until it answers again, you remove it, or you click **Acknowledge** in Needs You.
* **Router Access** and **Email Alerts**: the dashboard's **Settings › Setup** box opens the setup page at that step (**Change** or **Add**). Or open **http://NAS-ADDRESS:8180/setup** again. Either way it asks for the setup code first: on a NAS it is in the container's log or in `config/setup_code.txt`; on Windows, **Start menu › Firewalla Dashboard › Show the Setup Code** (a new one after each restart). Keys and passwords take effect without a restart.
* Advanced settings that the page doesn't show are in `config/settings.env` (see `settings.env.example`). After changing that file, restart the project in Container Manager (on Windows: stop and start the dashboard, see [Where Its Files Are](#where-its-files-are)).

To rename your network, use **Network Name** at the top of the dashboard's **Settings** page: the menu and the browser tab change at once, and the emails from the next start.

---

## Updating to a New Version

Each release is published as ready-made images, so there are no files to copy:

1. In **Container Manager › Project**, select **firewalla-dashboard** and click **Stop**.
2. Choose **Build** (under **Action**): it downloads the newest version.
3. Click **Start**, then reload the dashboard in your browser.

**The part on your router.** A small read-only filter runs on the router, installed by Setup. An update of the dashboard never touches it. When a new version ships a newer filter, the dashboard keeps working with the one you have and shows **Router Update Available** on Settings, saying what the update adds. To take it, open **Setup › Router Access**, paste the router's SSH password from the Firewalla app (used once, never kept) and press **Connect**; to stay as you are, do nothing.

Your settings, keys and history stay. If a release's notes say `compose.yaml` changed, download the new one (step 2, **Get the Files**) and put it in the folder before step 2, replacing the old one.

**Staying on one version:** copy `.env.example` to `.env` and add `IMAGE_TAG=v1.4` (the version you want). Remove the line to follow the newest again.

**Building it yourself** (to change the code): use `compose.build.yaml` in place of `compose.yaml`, for example `docker compose -f compose.build.yaml up -d --build`. It builds from the folder and reads the program from it, so a code change needs only a restart.

---

## Removing It

To remove the dashboard completely there are three things to do, in this order:

| | On a NAS | On a Windows PC |
|---|---|---|
| **1. Remove the dashboard itself** | [Note This Copy's ID](#1-note-this-copys-id), then [Remove It From the NAS](#2-remove-it-from-the-nas) | [Removing It From Windows](#removing-it-from-windows): note the ID on the uninstaller's last screen |
| **2. Clean up your router** | [Remove Its Key From the Router](#3-remove-its-key-from-the-router) | The same steps |
| **3. Clean up your accounts** | [Tidy Up Your Accounts](#4-tidy-up-your-accounts-if-you-made-them) | The same steps |

Nothing else is left behind: the dashboard never changes your router's rules, devices or settings, so there is nothing there to put back. Skipping part 2 is safe but untidy: the key that stays on the router can only read, only through the read-only filter, and only from the address your NAS or PC had.

Removing one copy touches only that copy. If another copy of the dashboard watches the same router (on this NAS or another), it keeps working: each copy has its own key on the router, and they share the read-only filter.

### 1. Note This Copy's ID

In **File Station**, open **docker › firewalla-dashboard › config › copy_id** and note the six letters and numbers in it. This copy's key on the router is named `firewalla-dashboard-shared-` followed by that ID.

### 2. Remove It From the NAS

1. **Container Manager › Project:** select **firewalla-dashboard**, click **Stop**, then **Action › Delete**.
2. **Container Manager › Image:** delete the dashboard's two images (their names start with `firewalla-dashboard`).
3. **File Station:** delete **docker › firewalla-dashboard**.

### 3. Remove Its Key From the Router

1. In the Firewalla app, open **Settings › Advanced › Configurations › SSH Console** and copy the password.
2. On a computer, open a terminal (Windows: **PowerShell**; Mac: **Terminal**) and type, with your router's address:

   ```
   ssh pi@ROUTER-ADDRESS
   ```

3. Paste the password when asked (nothing shows while you paste) and press Enter.
4. List the name on every key line. This changes nothing:

   ```
   awk '{print NR": "$NF}' ~/.ssh/authorized_keys
   ```

   Each copy of the dashboard has one line named `firewalla-dashboard-shared-` followed by its six-character ID. **If you didn't note your copy's ID**, this is where you find it: with one dashboard there is one such line. With more than one line, each copy still in use shows its own ID in its `config` folder (the file `copy_id`); a line whose ID belongs to no copy you still use is a leftover and can go too. Leave every line with another name alone.

5. Make a backup of the router's key list:

   ```
   cp ~/.ssh/authorized_keys ~/.ssh/authorized_keys.before-remove-dashboard
   ```

6. Remove only this copy's key, typing your copy's ID in place of `ID`:

   ```
   sed -i '/ firewalla-dashboard-shared-ID$/d' ~/.ssh/authorized_keys
   ```

7. Check it's gone. This prints `0`:

   ```
   grep -c firewalla-dashboard-shared-ID ~/.ssh/authorized_keys
   ```

8. **Only if no other copy** of the dashboard watches this router, also remove the read-only filter (then restart the router from the app):

   ```
   sudo rm -rf /home/pi/dashboard-filter /home/pi/.firewalla/config/post_main.d/dashboard-filter.sh
   ```

9. Type `exit`.

If anything looks wrong afterwards, the backup from step 5 puts the key list back as it was: `cp ~/.ssh/authorized_keys.before-remove-dashboard ~/.ssh/authorized_keys`.

### 4. Tidy Up Your Accounts (If You Made Them)

* **Claude Console › API Keys:** delete the "Dashboard" key.
* **MSP › Settings › API Tokens:** delete the dashboard's token.
* **Your email account:** delete the dashboard's app password.
* **Firewalla app:** remove the NAS's IP reservation only if you don't want it any more.

---

## Running It on Proxmox (Untested)

The dashboard runs anywhere Docker runs, so a **Proxmox** server works too: inside a small Linux container (LXC) or a virtual machine, with Docker in it. This hasn't been tried yet, so treat it as a guide and say how it went.

1. In Proxmox, create a **Debian 12 LXC** (or a VM) with about **2 cores, 2 GB of memory and 10 GB of disk**, on a network your Firewalla manages, with a **fixed address** (see [Give the NAS a Fixed Address](#give-the-nas-a-fixed-address): the same applies to the container).
2. If it is an LXC: in its **Options**, turn on **Nesting** (and **keyctl** if your Proxmox shows it), so Docker can run inside it. An unprivileged container is fine.
3. Start it, open its console and install Docker:
   ```
   apt update && apt install -y docker.io docker-compose-plugin
   ```
4. Copy the dashboard's files into a folder there (for example `/opt/firewalla-dashboard`), the same files as [Step 2](#step-2-put-the-dashboards-files-on-the-nas).
5. In that folder, start it (this downloads the ready-made images, for Intel/AMD or ARM):
   ```
   docker compose up -d
   ```
6. Find the setup code with `docker compose logs dashboard` (or read `config/setup_code.txt`), then open `http://<the container's address>:8180/setup` and follow it, as in [Step 5](#step-5-open-the-setup-page-and-follow-it).

To update: run `docker compose up -d` again in that folder: it downloads the newest release.

---

## If Something Goes Wrong

| What You See | What To Do |
|---|---|
| The page doesn't open at all | Check the project shows **Running** in Container Manager. If the NAS's firewall is on (**Control Panel › Security › Firewall**), allow port **8180** from your local network. |
| The project won't build or start | Check the NAS can reach the internet and **ghcr.io** (GitHub's image registry; it may be in Firewalla's Quarantine group: see [Before You Start](#before-you-start)), and that `compose.yaml` sits directly in the project's folder. |
| "Unknown address for this dashboard" | You opened it by a name with a dot in it. Use the NAS's IP address, or add that name in step 1 under **More**. |
| "That isn't this start's setup code" | The code changes at every start: take the newest one from the log or `config/setup_code.txt`. |
| "The router refused the password" | Copy it again from the app. It changes whenever the router restarts. |
| "The router doesn't answer on SSH from this NAS" | Turn SSH on in the app for the network the NAS is on, and check the NAS isn't in Quarantine. |
| "A different read-only filter is already installed" | Another version of the dashboard already watches this router. Nothing was changed; ask whoever set that one up. |
| The test email fails | Make sure you pasted an **app password** from your email provider, not your normal password, and picked the right provider. |
| The Ask buttons are greyed out | Claude isn't set up or was removed: add an Anthropic API key in **Settings › Ask Claude**. |
| Status is red: **Claude Is Disconnected** | Read the reason on **Settings › Ask Claude** (key refused, credit or monthly limit used up): fix it in the Console, add a new key there, or click **Remove Claude**. |
| Status is red: **Firewalla MSP Is Disconnected** | The token was refused (revoked or expired) or MSP didn't answer: make a new read-only token and save it in **Settings › Firewalla MSP**, or click **Remove MSP**. |
| The header doesn't show **LIVE** | Wait a minute. If it stays off, check SSH is still on in the app and the NAS kept its reserved address. |

---

## Credits

The dashboard downloads three free lists itself, on your NAS, every 30 days: **DuckDuckGo Tracker Radar** (which company a site belongs to; CC BY-NC-SA 4.0), the **Disconnect** tracking protection list, and **iptoasn.com** (which network owns an address). It checks your internet connection against Google, Cloudflare and Quad9. It is built with Python, FastAPI, Uvicorn and Requests, and Ask Claude uses Anthropic's Python library. Licence: the Firewalla Dashboard Personal Use Licence (see `LICENSE`); versions 1.3 and 1.4 were published under MIT and stay under it. Every package, list and service it uses, with its licence, is in `NOTICES.md` and on the dashboard's **Credits and Licences** page (Settings).
