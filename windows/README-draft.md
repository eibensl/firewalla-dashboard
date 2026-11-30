# Draft: the Windows section of the README

*(A draft for the README's rewrite. Not yet in README.md.)*

## On a Windows PC

The dashboard can also run on a Windows PC instead of a NAS: no Docker, nothing else to install. It runs in the background whenever the PC is on, even before anyone signs in, and you open it in your web browser. It only **reads** your router, exactly as on a NAS.

### What You Need

* A **Firewalla Gold or Purple** in **Router mode**, and the **Firewalla app** on your phone, signed in as the box's owner.
* **SSH turned on** in the Firewalla app: **Settings › Advanced › Configurations › SSH Console**. Keep it on: if it is turned off, the dashboard stops until it is on again.
* A PC with **Windows 11** or **Windows 10 (version 22H2)**, 64-bit, that **stays on and awake**: the dashboard watches your network only while the PC runs. You need an administrator account to install it.
* **Windows' OpenSSH Client.** Most PCs have it. If yours doesn't, the installer says so; add it in **Settings › System › Optional features › View features** (Windows 10: **Settings › Apps › Optional features › Add a feature**), search for **OpenSSH Client**, tick it and click **Next**, then **Add**.
* A **fixed address** for the PC: in the Firewalla app, tap **Devices**, find the PC, tap its **IP address** and choose **Reserved**. The dashboard's key on your router works only from that address.
* About **1 GB** of disk space (the program takes about 100 MB; the rest is room for its history) and **1 GB** of free memory.
* The optional extras are the same as on a NAS (MSP, email, Ask Claude): you add them later in the dashboard's own setup page. The installer asks for no keys or passwords.

### Download

1. On the dashboard's GitHub page, click **Releases** (on the right), then the newest release.
2. Under **Assets**, download **FirewallaDashboard-Setup-*version*.exe** (about 25 MB).

### Run the Installer

1. Double-click the downloaded file.
2. **"Windows protected your PC"**: the installer isn't signed with a paid certificate, so Windows doesn't know it yet. Click **More info**, check that it says **FirewallaDashboard-Setup**, then click **Run anyway**. (If your browser warns about the download first, choose **Keep**.)
3. Windows asks whether to let it make changes to your device: click **Yes**.

The installer's pages:

1. **Welcome** and **License Agreement**: what it is, and the licence (free for personal use, you may change it, not to be sold or used to make money without the author's permission; as it is, no warranty). Choose **I accept** and **Next**.
2. **What You Need**: the list above. It tells you if the OpenSSH Client is missing; you can go on and add it before the setup.
3. **Select Destination Location**: leave it as it is (`C:\Program Files\Firewalla Dashboard`).
4. **Who May Open It**:
   * **Only this PC**: the dashboard opens only in a browser on this PC. Nothing in Windows Firewall changes.
   * **This PC and other devices on my home network**: phones, tablets and other computers on your network can open it too. The installer adds **one** Windows Firewall rule, named **Firewalla Dashboard**, for the dashboard's port, only for devices on your own network and only while Windows treats it as **Private** (it says so if it isn't). Never forward a port to it on your router: it has no login.
5. **Port**: **8180** is offered. If the installer says it is in use, type another number from 1024 to 65535 (for example 8181) and remember it: it is part of the address.
6. **Keep This PC Awake**: tick it to set Windows' sleep setting for when the PC is plugged in to **Never**. Off unless you tick it; to change it back later, **Settings › System › Power & battery › Screen, sleep & hibernate timeouts** (Windows 10: **Settings › System › Power & sleep**).
7. **Ready to Install** shows your choices; click **Install**. It copies the program, starts the dashboard and waits until it answers (up to a minute).
8. **Completing**: it shows the **setup code**. Leave **Open the dashboard now** ticked and click **Finish**.

### Set It Up

The dashboard opens at **http://localhost:8180/next** (with your port) and shows its setup page. Type the setup code from the last page and follow the steps, as in [Step 5](#step-5-open-the-setup-page-and-follow-it). From another device on your network (if you allowed that), the address is **http://PC-NAME:8180/next** or **http://PC-ADDRESS:8180/next**.

A new setup code is made each time the dashboard starts: **Start menu › Firewalla Dashboard › Show the Setup Code**.

On Windows the dashboard uses the PC's own time zone: set it to your router's in **Settings › Time & language**.

### The Start Menu

**Start menu › Firewalla Dashboard**:

* **Open Firewalla Dashboard**: the dashboard in your browser.
* **Start Firewalla Dashboard** and **Stop Firewalla Dashboard**: they ask for an administrator. Stopped, it stays stopped until you start it again or Windows restarts.
* **Show the Setup Code**: asks for an administrator.
* **Open the Log Folder**: the dashboard's logs. Windows says you don't have permission: click **Continue** (an administrator account is needed).
* **Uninstall Firewalla Dashboard**.

### Where Its Files Are

* **The program**: `C:\Program Files\Firewalla Dashboard`. An update replaces it completely.
* **This copy's own files**: `C:\ProgramData\Firewalla Dashboard`, the same folders as on a NAS:
  * `config`: the router key, your other keys and passwords, `settings.env`, the setup code, and `windows.env` (the port and who may open it).
  * `data`: the database and history.
  * `logs`: `dashboard.log` (everything the dashboard does) and `FirewallaDashboard.wrapper.log` (the Windows service starting and stopping).

  Only administrators (and Windows itself) can open this folder: it holds your keys. File Explorer asks you to click **Continue**. To edit `settings.env`, open Notepad with **Run as administrator**, then open the file; after changing it, stop and start the dashboard.

The dashboard runs as a Windows service named **Firewalla Dashboard**, under Windows' own low-rights account **Local Service**, not as you.

### Updating to a New Version

1. Download the newer installer (see [Download](#download)) and run it.
2. It finds the installed copy: it offers your earlier answers (port, who may open it), stops the dashboard, replaces the program and starts it again.

Your settings, keys and history stay.

### Removing It

1. **Settings › Apps › Installed apps › Firewalla Dashboard › Uninstall** (or **Start menu › Firewalla Dashboard › Uninstall Firewalla Dashboard**).
2. It stops and removes the dashboard's service and its Windows Firewall rule, then asks: **Also delete this copy's settings, keys and history?**
   * **No** (the default): they stay in `C:\ProgramData\Firewalla Dashboard`, and a new install uses them again.
   * **Yes**: that folder is deleted too. This can't be undone.
3. Its last message gives this copy's ID. Your router still has this copy's key: remove it as in [Remove Its Key From the Router](#3-remove-its-key-from-the-router), using that ID. (If you kept the files, the ID is also in `C:\ProgramData\Firewalla Dashboard\config\copy_id`.) Then tidy up your accounts as in [step 4](#4-tidy-up-your-accounts-if-you-made-them).

If you ticked **Keep This PC Awake**, that setting stays: change it back in **Settings › System › Power & battery** if you like.

### If Something Goes Wrong (Windows)

* **The installer says the dashboard didn't answer**: open the log (**Start menu › Firewalla Dashboard › Open the Log Folder**, then `dashboard.log`) and look at the last lines. **Start Firewalla Dashboard** tries again.
* **Other devices can't open it**: check that you chose **This PC and other devices** (run the installer again to change it), that Windows treats your network as **Private** (**Settings › Network & internet › Wi-Fi** or **Ethernet** › your network › **Network profile type**), and that you use the PC's name or address, not `localhost`.
* **It stops when the PC sleeps**: run the installer again and tick **Keep This PC Awake**, or change the sleep setting yourself.
* **The router connection waits**: the log says so when Windows' OpenSSH Client is missing; add it (see [What You Need](#what-you-need-1)), then stop and start the dashboard.
