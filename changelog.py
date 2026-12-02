"""What's changed: release notes in plain words, shown once to each user after an upgrade.

Each release has an id (counting up), a date, a title and a few sentences written for the
person using the monitor, not for whoever built it. The list starts with the round that
replaced Uptime Kuma (2026-11-02); earlier builds were before the first upgrade.

Who has seen what: one internal setting, {username: highest id seen}. The key "*" is the
default for a user not in the map: a database that already had accounts when this build first
started gets no default, so everyone sees every note once; a fresh install sets it to the
newest id, so a new install starts with nothing to read. Accounts made later are marked as
having seen everything up to then.
"""

import ast
import json
import os
from typing import Any, Dict, List

import database

HERE = os.path.dirname(os.path.abspath(__file__))

SEEN_KEY = "changes_seen"

RELEASES: List[Dict[str, Any]] = [
    {"id": 1, "date": "2026-11-02", "title": "Security, availability and checks for websites", "items": [
        "Two-step login: each user can add an authenticator app, with recovery codes for a lost phone.",
        "Sensitive actions ask for your password again; the most sensitive ones (credentials, users) also ask for your authenticator code.",
        "Forgot your password? Reset it with your authenticator and a code sent to Telegram. From the container, /root/reset-admin.sh does it too.",
        "A new Availability page shows uptime over 24 hours, 7, 30 and 90 days, with response times and incidents, like a status page.",
        "Website checks: watch a page by its address, the answer it should give and text it must contain.",
        "A Proxmox dashboard: nodes, VMs, containers, storage, backups and failed tasks, read only.",
        "Graphs: drag across one to zoom in. Enlarge opens it in its own window.",
        "Telegram messages wait and try again while the internet is down; a message editor with ready-made texts; newly added devices stay quiet at first.",
        "Automation can send a Telegram message. Workflows can also start by themselves when something happens: a value crosses a line, a device goes offline, a service stops or a problem opens.",
        "Custom SNMP values: poll values a device's template does not read, found by browsing what the device answers.",
        "Fix SNMP rewrites a device's SNMP settings cleanly and shows you exactly what it will change first.",
        "Adding devices: scan several networks at once and look for services on a range of ports.",
        "Buttons that delete or change a lot wait a moment before they can be pressed.",
    ]},
    {"id": 2, "date": "2026-11-02", "title": "Backups and quieter notifications", "items": [
        "With Syncthing on, backups go straight into the synced folder, so your NAS holds them.",
        "The audit log can be searched and filtered by category and time.",
        "A quiet window for Telegram: messages still arrive, without a sound, between the times you choose. Serious problems still ring.",
        "Notification settings are split into Delivery, When and Messages.",
    ]},
    {"id": 3, "date": "2026-11-02", "title": "Proxmox and Fix SNMP, fixed", "items": [
        "Proxmox is switched on in Settings and gets its own page in the menu once it is connected.",
        "Click a Proxmox node, VM or container to see its CPU, memory, network and disk graphs.",
        "When a Proxmox token lacks permissions, the page says which ones instead of showing almost nothing.",
        "Fix SNMP now works on hosts and containers where it failed before.",
        "While you are in Settings its own menu replaces the main one, with Back to where you came from.",
        "Tables and settings line up properly.",
    ]},
    {"id": 4, "date": "2026-11-04", "title": "Availability ranges and smoother graphs", "items": [
        "Availability shows 24 hours, 7, 30 or 90 days, on its page and on each device.",
        "Graph lines are smooth curves; busy graphs show an average with a faint band up to the peaks.",
        "The setup guide only appears the first time and is no longer in the menu.",
        "The readout when you hover over an enlarged graph is no longer hidden behind the window.",
    ]},
    {"id": 5, "date": "2026-11-04", "title": "Safer upgrades", "items": [
        "An upgrade first checks your data with the new version and takes a backup. If the new version does not start, it puts everything back by itself.",
        "Restoring a backup checks it against this version first.",
        "An installer that was edited on Windows repairs itself instead of failing.",
    ]},
    {"id": 6, "date": "2026-11-04", "title": "Ping only devices, port scans and a clearer Add window", "items": [
        "Add something that only answers ping, with no SNMP needed. Scans suggest this for hosts without SNMP.",
        "Service scans check common ports, the ports you choose or all 65,535 (with a warning first). A running scan can be stopped.",
        "The Add window starts by asking what you are adding: something to ping, a device with statistics or a service.",
        "Setup can add any host as ping only. A new step looks for services on the devices you picked.",
    ]},
    {"id": 7, "date": "2026-11-04", "title": "Groups, tags and a guide", "items": [
        "Make your own groups, rename any group and choose the order.",
        "Tags label devices (office, critical) with a colour and a description. The Devices, Availability and Events pages filter by tag.",
        "Alert rules per tag: for example everything tagged critical can alert sooner.",
        "Dashboard tiles can show just one group or one tag.",
        "A Guide page in the menu explains every part of the monitor, with search.",
    ]},
    {"id": 8, "date": "2026-11-04", "title": "A clearer map", "items": [
        "The map is redrawn: each device is a card with its state, icon, address and kind. Lines run neatly from box to box with the switch ports marked on them.",
        "A box you drop snaps into place. Everything connected below it moves along.",
        "Zoom buttons, Fit and a key sit on the map itself.",
        "The monitor is no longer drawn on the map; the side panel says where it connects.",
        "On graphs with several lines, click a name under the graph to hide or show that line.",
    ]},
    {"id": 9, "date": "2026-11-04", "title": "HTTPS", "items": [
        "The monitor can be served over HTTPS, so passwords cannot be read off the network: with a certificate it makes itself or with your own (Settings, HTTPS).",
        "Old http:// links and bookmarks are sent on to https:// automatically.",
        "Certificates are kept in backups. You are warned before your own certificate expires.",
    ]},
    {"id": 10, "date": "2026-11-04", "title": "Custom SNMP values that do something; your own Overview", "items": [
        "Custom SNMP values have their own tab on each device, with a graph for each value and the SNMP browser built in.",
        "A custom value can go on the Overview, open a problem at a threshold and start a workflow. Automation lists them by the names you gave them.",
        "Choose which graphs a device's Overview shows (Choose graphs). Or press Add to overview on any graph in the Graphs tab.",
        "Tags are easier to reach: + tag beside every device on the Devices page. The tag filter is always there.",
        "Adding a dashboard tile asks which devices it covers: all of them, a group or a tag.",
        "This window: after an upgrade, your next login shows what changed.",
    ]},
    {"id": 11, "date": "2026-11-04", "title": "Fewer surprises", "items": [
        "One alert for one failure: when a switch goes down you get one message for it, listing the devices behind it, instead of one for each.",
        "Maintenance windows: start one on a device page; Settings sets one for a group, a tag or everything. Problems still show but no messages are sent. The downtime counts as planned.",
        "Forecasts: the Storage tab says when a volume or disk will be full at the rate it is growing; an alert rule warns two weeks ahead.",
        "Website checks on https:// addresses warn 21 days before the site's certificate runs out.",
        "A new Inventory page lists every device seen on the network, where it is plugged in and when it first appeared. A device never seen before is announced.",
        "Pi-hole: queries, blocking and a real DNS check every minute, on the Pi-hole's own DNS tab. DNS that is down or slow opens a problem.",
        "UniFi: signal, speed, roaming and experience for every Wi-Fi device, on each access point's Wireless tab.",
        "An optional daily or weekly summary on Telegram (Settings, Notifications, When).",
    ]},
    {"id": 12, "date": "2026-11-04", "title": "Wi-Fi and Pi-hole pages; a map that knows", "items": [
        "With UniFi connected, the map uses UniFi's own layout: which port each switch and access point is plugged into. Devices on Wi-Fi hang off the access point they are on.",
        "A Wi-Fi page: every access point side by side and every Wi-Fi device in one list, weakest signal first.",
        "Reconnect a device stuck on a far access point, from the Wi-Fi page or with the workflow step Reconnect weak Wi-Fi. At most once an hour per device; a never-reconnect list keeps printers and gadgets out of it.",
        "A Pi-hole page: today's figures, where queries go and what is blocked most. Pause blocking for 5, 30 or 60 minutes; it comes back on by itself. A pause raises no alert.",
        "UniFi accepts the site by its name (Home) or its id (default).",
    ]},
    {"id": 13, "date": "2026-11-04", "title": "More from Proxmox; a tidier Inventory", "items": [
        "The map places every monitored VM and container on the Proxmox node that runs it.",
        "New alert rules: a guest that starts at boot but is not running, one that keeps restarting, memory or a container's disk nearly full.",
        "Proxmox storage pools get forecasts: the node's Storage tab says when each one will be full.",
        "Monitor buttons on the Proxmox page and on the Inventory open the Add window with the name and address filled in.",
        "With a second token that may make changes: start, shut down and reboot guests from the Proxmox page. The workflow step Snapshot a Proxmox guest takes a snapshot before an update.",
        "The Inventory shows each device once. Access points and other UniFi gear used to appear once for every network card and radio.",
    ]},
    {"id": 14, "date": "2026-11-04", "title": "Ask the Telegram bot", "items": [
        "Send your bot /status, /problems, /device NAME or /changes and it answers: what is down, what is wrong, one device's figures and the last 24 hours.",
        "The commands only read. Only your own chat gets answers; any other is ignored and noted in the audit log.",
        "Write the replies your way: Settings, Notifications, Commands has a text for each one, with placeholders and a preview of your own figures.",
        "Switch it off with Answer commands in Settings, Notifications, Delivery.",
    ]},
    {"id": 15, "date": "2026-11-04", "title": "Your own Telegram commands", "items": [
        "Settings, Notifications, Commands is now a command builder: the built-in commands with their replies and Add command for your own.",
        "A command of your own shows what you choose: devices (picked one by one, by tag or by group), Wi-Fi networks, access points or devices, Proxmox guests, nodes or storage, Pi-hole, problems or storage forecasts.",
        "Write a header, a line repeated for each item and a footer, with placeholders: dozens per source plus any figure a device records. The preview is the real reply, from your data now.",
        "Filters such as only down, only running or only weak. A word after the command narrows the list: /wifi guest.",
        "Any command can be switched off, the built-in ones too. Telegram's command menu (type /) lists exactly what is on.",
    ]},
    {"id": 16, "date": "2026-11-04", "title": "Smarter message texts", "items": [
        "Every Telegram text understands conditions: {if down > 0} ... {else} ... {end}. Notifications, workflow messages and command replies alike.",
        "Arithmetic with {= up / total * 100 | round:1} and filters such as round, default, plural, bar, truncate, sort, first and join.",
        "Your own commands can be sorted by any of their placeholders (highest first if you like) and kept to at most so many lines.",
        "Up to 95 commands of your own.",
        "The message editors are wider and list these tricks to click in. Their preview uses the real engine.",
    ]},
    {"id": 17, "date": "2026-11-04", "title": "Fewer messages, quieter restarts, a better guide", "items": [
        "Messages that come at once are grouped: restart four access points and you get one message listing them, not one for each device. Settings, Notifications, When.",
        "A workflow step Suppress notifications keeps Telegram quiet for the devices it restarts until the run ends (plus a few minutes), without hiding the problems.",
        "Send Telegram in a workflow can send quietly, without a sound.",
        "The restart templates suppress notifications by default. New templates: snapshot, update and restart Proxmox guests; restart a service; free disk space; a health check; update Pi-hole; reconnect weak Wi-Fi.",
        "More command templates: free disk space, restart a service, a quick health check, Pi-hole updates and listing Proxmox guests.",
        "The guide has chapters, numbered topics and a proper search box. It fits the window.",
    ]},
    {"id": 18, "date": "2026-11-05", "title": "Install without a container", "items": [
        "The installer can skip the Proxmox container: infra.sh --local installs the monitor on the machine it runs on, a VM for example. Upgrades work the same way with --local --upgrade.",
    ]},
    {"id": 19, "date": "2026-11-07", "title": "A calmer inventory and fewer shutdown alerts", "items": [
        "Edit and Forget in the Inventory work again (they failed with Endpoint not found). Known on a row marks a device known straight away, online or not.",
        "Add a device puts in an address as known before it is ever seen.",
        "A Wi-Fi network column shows the SSID each Wi-Fi device last joined.",
        "Quiet networks: devices on a tenant's or guest SSID are kept but never announced or counted as new. One device can be made quiet too.",
        "A device that is always weak on Wi-Fi can be left out of the weak-signal problem from its Edit window. It can also get a lower line of its own.",
        "Shutting a machine down sends one offline message: its SNMP warning waits a minute and a half and is dropped once the device is offline.",
    ]},
    {"id": 20, "date": "2026-11-07", "title": "Host actions for Linux machines", "items": [
        "Host actions: 30 fixed maintenance jobs for Linux hosts, run once over SSH from the host's page or from one of its problems (Fix...).",
        "A problem lists the actions that suit it first. Storage filling up starts with Disk space: what is using it.",
        "Checks change nothing and run at one click. Clean-ups show what they would remove before they run.",
        "Restarts ask for the host's name and can take a Proxmox snapshot first. Restarting the whole machine mutes its notifications until it is back.",
        "Make this a workflow saves an action as a workflow on that host, to repeat on a schedule. The same jobs are in the workflow command templates.",
        "Every run is kept with its output on the Automation page and in the audit log.",
    ]},
    {"id": 21, "date": "2026-11-07", "title": "Quieter nights and better grouping", "items": [
        "Back online and resolved messages never ring in the silent window. They used to carry the outage's critical severity and rang.",
        "Grouping waits until messages stop coming, so machines shut down one after another arrive as one message (at most four times Wait to group).",
        "Grouped messages list Proxmox messages in their own section.",
        "A problem on a device that is already offline is not sent: the offline message covers it. A Proxmox guest stopped on a machine you shut down no longer sends a second message.",
        "Send silent test (Settings, Notifications) sends a message without a sound and shows the monitor's clock.",
        "Device restarted leaves Active problems after a minute instead of 30.",
    ]},
    {"id": 22, "date": "2026-11-08", "title": "Several dashboards, tags you can see, a calmer Edit device", "items": [
        "Several dashboards: + Add dashboard starts a blank one or one of 20 ready-made ones (Proxmox, Wi-Fi, Morning check, Wall screen and more). Switch between them from the list beside the title; each is saved for everyone.",
        "Edit dashboard can rename the dashboard and each tile (Rename on the tile) and delete a dashboard.",
        "New tiles: Offline now, Proxmox guests, Pi-hole, Disks filling up, Host actions, Workflow runs, Maintenance windows, New devices and a Note.",
        "Tags on the Devices page: + tag shows how many tags a device has; hover over it to see them. Clicking it opens a tag manager: the applied tags (click to remove), the other tags (click to add) and a box for a new one. Adding or removing tags for several devices uses the same window.",
        "Edit device is wider and split in two: the device (name, address, group, tags) and how it is watched (template, ping, SNMP as one optional part).",
        "Automation: the steps on the left are grouped and coloured by what they do, the same colours as on the canvas. Templates are a second tab on the left; the right side shows what you picked.",
        "Eight new workflow templates made of host actions: weekly tidy-up, disk filling up, security report, updates then restart outdated services, Docker tidy-up, disk health, Proxmox host check and clearing failed services.",
        "Signed out, the login screen is the whole page: refreshing never shows the page behind it. You still return to where you were after logging in.",
        "Going into Settings and back slides the menu instead of switching it at once.",
    ]},
    {"id": 23, "date": "2026-11-08", "title": "Accurate groups, quicker all-clears, SSH in one paste", "items": [
        "A grouped offline message lists the devices behind each one and counts them: Offline (6): switch-01 (+ nas-01, web-app), media-server (+ downloads), test.",
        "Guest is stopped clears within a minute of Proxmox reporting the guest running. It used to wait out Resolve after as well.",
        "Volume or disk filling up warns only from 80% full. A disk at 57% that grows quickly is no longer a warning.",
        "Fix SNMP and Host actions: when SSH does not let the monitor in, Copy console commands gives one line to paste into the host's root shell. It installs SSH when missing, lets the monitor's address log in with a password or key (root too, from that address only) and restarts SSH. Then try again.",
        "The installer: a new container gets a 20 GB disk. A first install asks for the container ID, its name and DHCP or a fixed address (with gateway), in a framed box with your settings as the answers Enter keeps.",
        "Running bash infra.sh without options shows a menu (install, upgrade, check, rebuild, preview); the choice is confirmed with yes. --upgrade and the other options skip it.",
        "Upgrade, check and rebuild find the monitor's container by its Proxmox tag homelab-monitor, set on new installs. Without the tag they stop and show the command that adds it. Upgrades never change the container's CPU, memory, disk or network; a rebuild keeps them too.",
    ]},
    {"id": 24, "date": "2026-11-08", "title": "Restore in place, upgrade screens, phones", "items": [
        "The installer menu has Restore a backup (also bash infra.sh --restore). It keeps the container, lists every backup it can see (the container's own folder, the Syncthing folder, mounted shares and /root) with date, version and size. It restores the one you pick: a copy of what is there now is kept first, the app and its data are wiped, a fresh copy of the app goes in and the backup is restored. No backups found: it stops and says where to put one.",
        "If a restore fails after the wipe, the copy of what was there is put back. The container's CPU, memory, disk and network are never changed.",
        "Upgrade and the upgrade check use the same progress screen as an install (steps, a bar and the time), then end on a framed summary with what the check found.",
        "Phones: the menu is a drawer behind the menu button at the top left, pages fit the screen instead of zooming out, tables scroll sideways inside their panel, dashboard tiles and grids drop to one column and windows fill the screen.",
        "Phones: fields use larger text, so the phone no longer zooms in when you tap one. The Devices list shows status, name, address and ping; the device's page has the rest.",
    ]},
    {"id": 25, "date": "2026-11-08", "title": "Security hardening", "items": [
        "Stronger protection all round, after a full security review of the app and of how it is installed. Nothing changes in day to day use; a few actions now ask a little more.",
        "The Test buttons for Pi-hole, UniFi and Proxmox ask for the password again when the address or certificate changes, so a stored password is only ever sent to the place it was saved for. They also ask for your password first, like saving.",
        "Users who may manage users can no longer make anyone an administrator, give permissions they do not have themselves, change an administrator or change their own rights. Workflow run logs need workflow rights and show only the devices you can see.",
        "Workflows: saving one asks for your password and checks your device access; a scheduled run is skipped when the person who saved it no longer has the rights. Changing a device's address forgets its approved SSH host key; using a password credential in an action needs Manage credentials.",
        "Find my chat now listens only while you search and shows the chat's name for you to confirm. Logins, password checks and 2FA codes are limited per account as well as per address, a code can be used only once even when sent twice at the same moment. Turning 2FA on or off logs out your other sessions.",
        "Web checks no longer follow redirects or reach the monitor's own addresses. Browsers are told to stay on HTTPS once they have used it.",
        "The container: only SSH and the web page can be reached from outside, from private addresses or the ones in ADMIN_NET; new SSH connections are limited per address. ROOT_SSH_KEY switches root to key logins only.",
        "Backups can seal their key with a passphrase (BACKUP_PASSPHRASE), so a copy of the backup share opens nothing without it. Restore shows the shares and Syncthing settings a backup will apply and only lists backups with plain file names.",
        "Shares and the Syncthing folder must sit below /mnt or /srv and are mounted so nothing on them can run as a program. The container checks this itself before mounting, whatever the database or a backup says.",
        "New setting UNPRIVILEGED=1 makes the safer kind of container, where the Proxmox host copies files in from NFS shares. The installer checks the app it carries against a checksum, sets the root password without showing it to other programs and carries Syncthing's signing key instead of downloading it.",
    ]},
    {"id": 26, "date": "2026-11-08", "title": "Update from the app", "items": [
        "Settings, Updates checks the project's releases and installs a new version in place. A release is installed only when its signature matches the key built into your copy and it is newer than what runs now.",
        "Every update backs up first and keeps that backup with the previous version for two days. If the new version does not start, the previous one is put back by itself.",
        "For those two days the update can be undone: back to the previous version with today's data (when the data still suits it) or with the data from just before the update. The state at that moment is backed up first.",
        "Updating keeps the settings the monitor was installed with, such as its port and who may reach it. Only root on the box can reach GitHub; the monitor itself stays offline. bash infra.sh --upgrade still works without internet access.",
    ]},
    {"id": 27, "date": "2026-11-08", "title": "Friendlier updates and a fixed upgrade", "items": [
        "Upgrading to 0.8.0 could fail and put the previous version back: the new version was missing a file it needs to start. 0.9.0 has everything it needs. The tests now check that every part of the app is packed into infra.sh.",
        "The upgrade also stopped early on installs made before 0.8.0 because a folder was created too late. Its data check could crash instead of reporting what it found. Both are fixed. When the new version cannot put the old data back after a failed upgrade, the previous version now does it.",
        "The monitor looks for a new version once a day by itself. When one is out, a red number appears on Settings in the menu and on Updates. Check for updates every day can be turned off in the Updates card.",
        "The Updates card shows what is new in every version between yours and the newest, so nothing is missed. Skip this version hides the red number until a newer version comes out.",
        "Updating shows its progress step by step, waits while the monitor restarts and reconnects by itself. It ends with the new version running or with what went wrong while the previous version runs again.",
        "Update history lists every update, upgrade and undo with its result. View log shows the full log of each one in the page, with Copy and Save as a file. Upgrades run from the Proxmox host are listed too. Passwords and tokens in a log are masked.",
    ]},
    {"id": 28, "date": "2026-11-08", "title": "A new name for the installer, demo data to look around", "items": [
        "The installer is now called home_monitor.sh (it was infra.sh). It is the same file: installs made with the old name upgrade as before. Each release carries both names so every installed copy can update.",
        "Getting started is easier: open the Proxmox shell, download home_monitor.sh with one curl line, make it runnable with chmod +x and run it. The project page walks through it step by step, on Proxmox or on a spare computer.",
        "New installs can start with demo data: sixteen made-up devices with a week of history, to look around before pointing the monitor at your network. Their readings are invented on the monitor, so nothing is sent to them.",
        "Settings, Demo data appears only on a monitor with demo data. Remove the demo data deletes exactly what it added and keeps your account, settings and your own devices. With nothing left the setup guide opens to find your network.",
    ]},
    {"id": 29, "date": "2026-11-08", "title": "Report a problem", "items": [
        "Settings, System, Report a problem makes a short report to attach to an issue on the project's GitHub page: the version, how the monitor was installed, device counts, recent updates and recent warnings.",
        "Addresses, device and user names and anything that looks like a password are masked. Stored passwords are never read. You see the whole report first and copy it yourself: the monitor sends nothing.",
        "When the web page will not open, ./home_monitor.sh --report on the Proxmox host makes the same report with the end of the service log. It changes nothing.",
        "After an update, Settings, Updates no longer says you skipped the version you just installed.",
    ]},
    {"id": 30, "date": "2026-11-08", "title": "Updates that are cut short", "items": [
        "Fixed: an update could fail with the new version unable to start, because the web port was still held by connections the old version had just closed. The new version now takes the port as soon as the old one has stopped. While it waits, the monitor no longer restarts over and over, which kept the processor busy.",
        "An update cut short by a restart (or a power cut) no longer leaves Settings, Updates waiting for ever with its buttons locked. When the monitor starts again it puts the app in one piece, records what happened in the update history and lets you try again.",
        "When the new version was already in place but not yet checked, Undo stays open for two days to put the previous version and its data back.",
        "The problem report from the Proxmox host also shows the updater's own log.",
    ]},
    {"id": 31, "date": "2026-11-08", "title": "Acknowledged problems have their own place", "items": [
        "A problem you acknowledge has been seen to. It now leaves the dashboard and Current problems and waits under Acknowledged problems on the Devices page, with its note and an Unacknowledge button, until its cause clears.",
    ]},
    {"id": 32, "date": "2026-11-10", "title": "Security fixes", "items": [
        "Every value from a device or integration is now made safe before it is shown on a page.",
        "Number columns holding anything but a number now show a dash.",
        "Message templates can no longer use up the monitor's memory. A template that grows too large now sends a short notice. The live preview needs permission to edit messages or workflows.",
        "Guessing an authenticator code is now much slower. Wrong codes count towards the login lockout and a correct password no longer resets it.",
        "Copy console commands now really sets up key login for an SSH key credential, with password login from the monitor turned off. For a password credential it warns you first. If you used it with a key credential before, paste the new commands again.",
        "Settings now reminds you when Pi-hole is connected over http://.",
        "The README now has a short note to read before you install: Home Monitor is a hobby project that comes as is, without warranty or a promise of support. Please try it somewhere you can afford to lose and keep your own backups.",
        "A new Use stored credentials permission now says plainly who can run commands on your hosts. Operators have it. Users you gave other permissions keep what they could do: the update gives it to them and tells administrators once.",
        "Approving an SSH host key now needs Manage credentials.",
        "People limited to some devices can now only change those devices. The map, dashboards, groups and tags are shared by everyone, so changing them needs access to every device.",
        "Pausing Pi-hole blocking and reconnecting a Wi-Fi device now ask for your password first.",
        "A user manager limited to some devices can no longer change someone who can see more.",
        "Backups can now prove they were not changed. Set a backup passphrase with /root/backup-passphrase.sh in the container and keep it in your password manager. Settings, Backups reminds you until one is set.",
        "Without a backup passphrase, backups that leave the box no longer carry the key to your stored passwords.",
        "A restore now shows the accounts in a backup it cannot prove unchanged and asks you to type UNVERIFIED. RESTORE=\"latest\" refuses such a backup unless you set RESTORE_UNVERIFIED=\"yes\".",
        "Copies made before an update, upgrade or restore now live in a folder only root can read. Older copies are cleared away after a while.",
        "Undo after an update now uses only the copy the box recorded when it made it. It checks that copy first. The trial run of your data before an update or restore now runs as the monitor's own account instead of root.",
        "The installer now asks which kind of container you want and warns plainly about a privileged container or root SSH with a password.",
        "You can paste an SSH key during the install. The last screen now says correctly how root logs in.",
        "The installer checks ADMIN_NET and SNMP_ALLOW strictly and tests the firewall rules before turning them on.",
        "If the inbound firewall cannot start the last screen now says so instead of up and running.",
        "An upgrade keeps who may reach the box unless you agree to a change.",
        "An install with --local now says plainly that it adds no inbound firewall.",
        "Checking the installer's signature is now part of the install steps and the release key's fingerprint is published.",
        "The web server now drops clients that send too slowly and limits how many connections it serves at once. The monitor's service has memory and task limits, so it cannot use up its container. Very long SSH output is now cut off while it is read.",
        "If HTTPS stops working the monitor keeps running and tells you, but it no longer accepts logins from other computers over plain HTTP.",
        "Turning HTTPS off and then back on with the same names now really turns it on again. Before, it stayed on plain HTTP.",
        "The audit log now records who made each change and from which address. It is kept for at least 90 days, separately from events.",
        "New Telegram security alerts tell you about changes to users, credentials and host keys, login lockouts, HTTPS problems, updates and restores. They are on when Telegram is set up and can be turned off.",
        "You can now require two-factor authentication for administrators or for everyone, in Settings, Login security. It is off until you turn it on.",
    ]},
    {"id": 33, "date": "2026-11-10", "title": "Set the backup passphrase in the app", "items": [
        "You can now set or change the backup passphrase in Settings, Backups. It asks for your password first, then the container saves the passphrase and makes a sealed backup at once. Telegram sends a security alert when it changes. The command in the container still works too.",
    ]},
    {"id": 34, "date": "2026-11-13", "title": "Guest Wi-Fi and one list of changed alerts", "items": [
        "Each Wi-Fi network can now have its own weak signal rule: never reported or below a line of its own. Phones on a guest network that change their address no longer fill the weak signal problem. Set it in Inventory, Wi-Fi networks, beside Quiet. A device's own rule still wins.",
        "Settings, Notifications has a new tab, Changed alerts. It lists everything you changed from the defaults in one place: alert rules, maintenance windows, quiet networks and devices and weak Wi-Fi rules. Each line links to where it is changed.",
        "Updating from 0.11.0 or older could fail because the old version kept its web port busy for a minute or two after it stopped. The update now waits until the port is free before starting the new version. Undo waits the same way.",
    ]},
    {"id": 36, "date": "2026-11-14", "title": "SNMPv3 and an SNMP check", "items": [
        "Devices can now be read with SNMPv3: a user name and passwords instead of a community. Choose v3 in Add or Edit device, one device at a time. Devices without v3 stay on v2c.",
        "Use privacy (encryption) is a tick box. With it on, nobody on the network can read what the device sends. Leave it off for devices that only sign their answers. You can turn it on later.",
        "A new SNMP check on each device's page tries the device step by step and says what to change. It even spots a device set to the old MD5 method and tells you to choose SHA on it.",
        "Fix SNMP writes the SNMPv3 user for a device on v3. It keeps other SNMPv3 users and extension lines from the old file and removes only what grants access.",
        "The guide has a new page: Setting up SNMPv3 on a device.",
        "After an update that needs something done, like setting a backup passphrase, an administrator sees one screen that keeps the app closed until it is done. Everyone else is just told.",
        "The SNMP version setting is gone from Settings: each device chooses its own.",
        "The Dashboard and Back to top icons are drawn afresh for Home Monitor.",
        "Behind the scenes, the automatic tests now run in a third of the time.",
    ]},
    {"id": 38, "date": "2026-11-14", "title": "Reports, a tidier Settings and a guide that understands questions", "items": [
        "A new Reports page: ready-made reports you can adjust, shown as a table with charts and downloaded as a PDF or a CSV file.",
        "A report covers all devices, one group, one tag or one device. You choose the columns, their order, the sorting and the period.",
        "Save a report to run every day, week or month. The newest files are kept on the monitor and can also go to Telegram.",
        "The Devices and SNMP settings report shows which devices use v2c and which use v3.",
        "Edit device has Test SNMP: it tries the settings you typed before you save them.",
        "Settings is grouped into Monitoring, Alerts, Integrations and System. Users and sign-in share one page, so do data and backups. System has tabs for Status, Updates and HTTPS.",
        "The weak Wi-Fi rule per network moved to Alert rules, under Apply to: Wi-Fi networks. Quiet networks stay in Inventory.",
        "After an update the open page reloads itself as soon as nothing is being edited. The update also shows on the Events page and in the bell.",
        "A warning whose cause has gone is marked Fixed in the bell and no longer counts as unread.",
        "The map shows the Wi-Fi devices of each access point with their signal. The Traffic button shows how busy measured links are.",
        "The Pi-hole page adds the most asked domains, the busiest clients, the kinds of query and how much is answered from its cache.",
        "Inventory has tiles that count each kind of device and filter the list with a click.",
        "The guide search reads whole questions. It skips small words like how do I, also finds other forms of a word and finds related words (SSID also finds Wi-Fi networks).",
        "Best answers above the guide lists the paragraphs that fit best. Click one and the guide scrolls to it and makes it pulse.",
    ]},
    {"id": 39, "date": "2026-11-14", "title": "A livelier map and an organised inventory", "items": [
        "The map has a Wi-Fi button. It draws the devices on each access point around it, green for a good signal and orange for a weak one.",
        "With Traffic on, blue dashes flow down a measured link and green ones flow up. The more traffic, the faster they move.",
        "A globe above your gateway stands for the internet. With Traffic on it shows what comes down from the internet and what goes up.",
        "The inventory sorts itself into folding groups: by where a device connects, its Wi-Fi network, its maker, new or known, monitored or not.",
        "Sort the inventory by last seen, first seen, name, IP address or maker. Your browser remembers the choice.",
    ]},
    {"id": 40, "date": "2026-11-15", "title": "A tidier map", "items": [
        "A box on the map with devices below it can fold them away with the small button under it. It then shows how many are hidden.",
        "Tidy arranges what is shown as a neat tree while you look, so the rest closes up around a folded branch. Your own arrangement stays as it is.",
    ]},
    {"id": 42, "date": "2026-11-15", "title": "Reports that read like reports and a calmer map", "items": [
        "Every report now reads like one: a header with what it covers, figures with how they changed since the period before, a short summary in plain words, a main chart, smaller charts two to a row and tables with coloured labels.",
        "New report templates: Monthly health summary, Status now, Latency (ping), Interface bandwidth, Alerts and events summary and Single device.",
        "The existing reports were rebuilt the same way, with targets and limits drawn on their charts. The PDF looks like the page.",
        "Tidy on the map draws straight lines and stands each branch in a neat column. A device with its own services has them beside it.",
        "In Tidy you can pull a box a little and it springs back into place. With Wi-Fi on, an access point gets room for its devices beside it.",
        "Expand all shows every folded branch again. Folding and unfolding glide instead of jumping.",
        "After an update the green tick draws itself once. Before, it kept drawing itself again every couple of seconds.",
    ]},
    {"id": 43, "date": "2026-11-15", "title": "Your own reports and many more templates", "items": [
        "New custom report builds a report from scratch: key figures, charts, tables, your own text and device details, in the order you choose.",
        "When you add a chart, pick a question such as Are we meeting our target? or the data you want. Only the charts that suit it are offered.",
        "Start from this template copies any template into the builder so you can change it.",
        "The templates are sorted into groups and eight new ones join them, among them Availability and SLA, Capacity planning forecast, Weekly alert and event summary, Device deep dive, Group comparison and Shift handover.",
        "Reports gain many new kinds of chart, from gauges and calendars to outage timelines, forecasts with their range and box plots. They look the same in the PDF.",
        "Where the monitor does not collect what a report would like, the report says so and shows the nearest thing.",
        "In Add device, Hide already monitored leaves only the new hosts in the scan results.",
    ]},
    {"id": 44, "date": "2026-11-15", "title": "Incidents, changes and truer reports", "items": [
        "Incidents: open one from scratch or straight from a problem, then keep its owner, priority, status, notes and actions with due dates in one place.",
        "Changes: mark a maintenance window as a change and it joins a dated change log kept for a year.",
        "The health summary, the outage review and the shift handover now use your incidents and changes.",
        "Each ping check now sends three pings a fifth of a second apart. Reports show true packet loss and jitter.",
        "Switches that speak LLDP tell the map exactly which port connects to which. Their neighbours show on the device's Ports tab.",
        "A custom SNMP value can be a capacity reading with a limit, such as DHCP leases or firewall sessions. It joins the capacity bars and forecasts.",
    ]},
    {"id": 45, "date": "2026-11-22", "title": "A message when a new version is out", "items": [
        "When the daily check or Check for updates finds a new version, Telegram tells you once, with what is new and where to update.",
        "A version you chose to skip sends no message. Switch the message off or change its words in Settings, Notifications.",
    ]},
    {"id": 46, "date": "2026-11-24", "title": "Home Monitor 1.0 is here", "items": [
        "Welcome to Home Monitor 1.0! What began as a small way to watch a home network now looks after your devices, services, Proxmox hosts, backups and updates in one place.",
        "Thank you for running it, reporting problems and sharing ideas along the way. This is a big day for a small hobby project.",
        "Everything you have set up carries straight on. Your devices, history, alerts and settings stay just as they were.",
        "Installing a new container no longer stops without a word on a Proxmox host whose highest numbered container is not a monitor.",
        "A port check now tells you when its port stops answering while the host still answers ping.",
        "The Device deep dive report opens again for devices with packet loss figures.",
        "When a backup or a restart keeps the database busy for a moment, the monitor waits a little longer and notes it in one short line.",
        "Right after a Proxmox guest starts, Take a snapshot first works at once and the audit log names the guest.",
        "An outage review always shows the incident's own notes and changes on its timeline, however busy the network was.",
        "A backup folder that is a link is refused before anything is written, with a clear message.",
    ]},
    {"id": 49, "date": "2026-11-28", "title": "Restore across versions and sealed backups", "items": [
        "A backup made with a newer version can now be restored. The monitor first updates itself to the backup's version or to the newest one, whichever you choose. A backup is never restored into an older version.",
        "Restore a backup from the web page: Settings, Data and backups has Restore from a file. A new install can also start from a backup on its first screen with the setup code the installer printed.",
        "Administrators can download a backup from Settings after confirming with their password and code.",
        "Every backup is now sealed. A backup passphrase is needed before any backup is made, because a backup holds the key to every password the monitor stores. Until one is set, backups are paused and the page says so. Setting it also seals the backups made before.",
        "The copies the monitor keeps for itself before an update or a restore are sealed too, each with a key of its own. Undo still works without your passphrase.",
        "What's new groups notes by version. When you catch up on several versions, the newest two are open and older ones are folded.",
        "A very busy disk no longer holds the database for seconds while ordinary readings are saved.",
        "A Proxmox container no longer shows its host's temperature sensors and disk throughput as its own, so one hot host CPU warns once. This needs the Proxmox connection.",
    ]},
    {"id": 50, "date": "2026-11-28", "title": "A second look: Modern", "items": [
        "Settings has a new Themes page. Classic is the monitor as it has always looked and stays the default. Modern uses calm neutral greys, softer corners and quieter controls.",
        "Each person picks their own theme and it follows them to any browser. Everything works the same in both, in light and in dark.",
        "In Modern, on or off settings are switches and status labels read in normal words.",
    ]},
    {"id": 51, "date": "2026-11-28", "title": "Check for updates answers after a restart", "items": [
        "After the monitor's machine restarted, Check for updates could stay on Checking for ever. The helper that answers it now always starts again.",
        "A check asked while that helper was not running is answered once the machine has started again.",
        "Checking for updates no longer spins for ever: after 5 minutes without an answer the page says so and lets you ask again.",
    ]},
    {"id": 52, "date": "2026-11-29", "title": "Made for your phone", "items": [
        "On a phone, wide tables turn into cards: each row is one card with its column names, so nothing is cut off or needs scrolling sideways. The event log is the clearest example.",
        "Sections fold on a phone: tap a heading to fold it away. The monitor remembers it in that browser.",
        "Buttons are bigger on a phone. A device's buttons sit in one row you can swipe and a problem's buttons sit under its text.",
        "Text is a little larger on a phone and a device's six figures sit two side by side.",
        "Works the same in Classic and Modern. Nothing changes on a computer.",
    ]},
    {"id": 53, "date": "2026-11-29", "title": "Your internet speeds", "items": [
        "Settings has a new Internet page: enter the download and upload speeds your internet plan gives you.",
        "The Dashboard's WAN tile shows those speeds with how much of each is in use. The Status summary and the map's Internet show it too.",
        "A new alert tells you when the internet stays busy: download or upload at a share of your speeds for as long as you choose.",
        "Another tells you when one device uses much of the internet, from what UniFi measures. It goes on that device when the monitor knows it.",
        "Both alerts are off until you switch them on, right on the Internet page or under Alert rules.",
    ]},
    {"id": 54, "date": "2026-11-29", "title": "Internet use per device", "items": [
        "Each device in the Inventory can have its own internet use line: Edit, Internet use. A child's tablet can be reported at 25% while the rest stay at the usual line.",
        "A device that is meant to fill the line, such as a backup box, can be left out instead.",
        "A line of its own works even while the alert is off for everyone else. It shows in the Inventory list and under Notifications, Changed alerts.",
    ]},
    {"id": 55, "date": "2026-12-02", "title": "The network Diagram", "items": [
        "The Map has a new Diagram tab: your network as a tidy picture of cards, from the internet down to every device. Nothing to type in, it draws itself from what the monitor knows.",
        "Lines are as thick as the link is fast. Switches show their ports and each line leaves from its own port. Proxmox hosts hold their containers and virtual machines.",
        "Live traffic flows along the lines with how full each link is, orange when it gets busy and red when it is nearly full. Drag the background to move around and use the mouse wheel to zoom.",
        "Cards show what the monitor knows: CPU, memory and disk, uptime, Wi-Fi devices, Pi-hole queries. Each card takes the colour of its network, named as in UniFi when that is on.",
        "Drag cards where you like them and hide the ones you do not want to see. Export a PNG or SVG with names and addresses left out for sharing.",
    ]},
    {"id": 56, "date": "2026-12-02", "title": "Traffic labels on the Diagram", "items": [
        "A traffic label on the Diagram no longer slips onto the cards when two lines leave a switch side by side. It finds room along its own line.",
    ]},
    {"id": 57, "date": "2026-12-02", "title": "Devices you do not monitor, on the Diagram", "items": [
        "The Diagram has two new switches: Monitored and Not monitored. Show either one or both.",
        "Not monitored draws the devices your switches see that the monitor does not watch, such as a PC on a switch port. Each gets a simple card with a dashed outline: its name, address and maker, the port it is plugged into and when it was last seen. Several behind one port share a card.",
        "A device on a switch read over SNMP shows that port's live traffic on its line. Clicking its card opens the Inventory.",
        "After an update the Updates page shows one card instead of two. Reload the page sits beside Check for updates, only while your open page is still the old version.",
    ]},
]
LATEST = max(r["id"] for r in RELEASES)


def _seen_map() -> Dict[str, int]:
    try:
        value = json.loads(database.get_all_settings().get(SEEN_KEY) or "")
        return value if isinstance(value, dict) else {}
    except ValueError:
        return {}


def first_run(existing: Dict[str, str], has_accounts: bool) -> None:
    """The first start of this build on a database: upgraded installs read every note once,
    a fresh install starts with nothing unread."""
    if SEEN_KEY in existing:
        return
    database.set_internal_setting(SEEN_KEY, json.dumps({} if has_accounts else {"*": LATEST}))


def seen(username: str) -> int:
    m = _seen_map()
    return int(m.get(username, m.get("*", 0)) or 0)


def mark_seen(username: str, upto: int = LATEST) -> None:
    m = _seen_map()
    m[username] = max(int(m.get(username, 0) or 0), upto)
    database.set_internal_setting(SEEN_KEY, json.dumps(m))


_versions_cache: Dict[int, str] = {}


def versions() -> Dict[int, str]:
    """Which release note is which version: release-versions.json in a build (deploy/build.py writes it from
    VERSIONS), else VERSIONS read from deploy/changelog_md.py in the source tree (parsed, never run). Notes not
    released yet have no version. Empty when neither can be read: the notes still show, without versions."""
    if _versions_cache:
        return _versions_cache
    found: Dict[int, str] = {}
    try:
        with open(os.path.join(HERE, "release-versions.json"), encoding="utf-8") as f:
            found = {int(k): str(v) for k, v in json.load(f).items()}
    except (OSError, ValueError, AttributeError):
        try:
            with open(os.path.join(HERE, "deploy", "changelog_md.py"), encoding="utf-8") as f:
                tree = ast.parse(f.read())
            for node in tree.body:
                if isinstance(node, ast.Assign) and any(getattr(t, "id", "") == "VERSIONS" for t in node.targets):
                    found = {int(k): str(v) for k, v in ast.literal_eval(node.value).items()}
        except (OSError, SyntaxError, ValueError):
            found = {}
    _versions_cache.update(found)
    return found


def view(username: str) -> Dict[str, Any]:
    """Every release, newest first, with its version when it has one, and which of them this user has not read
    yet. After a restore of an older backup or an update that jumps several versions this can be many: the page
    groups them by version and folds the older ones (task 295)."""
    s = seen(username)
    known = versions()

    def version_of(rid: int) -> str:
        # A note without its own entry shipped with the next version up (the ship skill numbers the newest note).
        later = [k for k in known if k >= rid]
        return known[min(later)] if later else ""
    releases = [dict(r, version=version_of(r["id"])) for r in sorted(RELEASES, key=lambda r: -r["id"])]
    return {"releases": releases, "latest": LATEST, "unseen": [r["id"] for r in RELEASES if r["id"] > s]}
