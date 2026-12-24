# Craftland Control Center — NEXUS UI

> **Note:** Purani saari 987 IDs delete kar di gayi hain. Ab sirf neeche wale
> 4 low-honour bots (`accounts.json`) loaded hain. Passwords sirf
> `accounts.json` me hain — is README me nahi.

## Loaded Bots (Honour < 90)

| Guest UID (login) | Ingame Name | Ingame UID | Honour | Region |
|---|---|---|---|---|
| 8518835508 | DC MAHAKAL | 19300397989 | 89 | IND |
| 8518843499 | DC MAHAKAL | 19300412654 | 89 | IND |
| 8518851436 | DC MAHAKAL | 19300428482 | 89 | IND |
| 8518826639 | DC MAHAKAL | 19300383565 | 89 | IND |

- Login ke liye hamesha **Guest UID + Password** use hota hai (`uid` field).
- Ingame Name / Ingame UID / Honour / Region sirf UI display ke liye extra fields hain,
  protocol login inhe ignore karta hai.

## Quick Start
- **Linux VPS / Android Termux:**
  ```bash
  bash start.sh
  ```
  (Or `python3 ui_server.py --host 0.0.0.0 --port 8765 --no-browser`)
  Open `http://<YOUR_VPS_IP>:8765` (or `http://127.0.0.1:8765` on Termux browser).
- **Windows:** Double-click `run_ui.bat` or run `python ui_server.py`.

Login: `admin` / `craftland123` (env `CRAFTLAND_USER` / `CRAFTLAND_PASS` se badal sakte ho)

## Features (NEXUS UI)
- **NEXUS Design System:** Obsidian glass panels, electric lime + cyan accents,
  animated aurora/grid background, optional 3D wireframe core (desktop) and a
  mobile dock with live selected-count + START/STOP. `Eco Mobile` / `3D Ultra`
  button se render mode toggle hota hai (mobile par default Eco).
- **Bot Fleet Cards:** Har bot ka Ingame Name, Guest UID, Ingame UID, Region chip,
  live status dot (`available` / `in_match` / `off` / `banned`) aur `Khele Nx` count.
  Card pe click = select/deselect, `Start` / `End` buttons per-account control ke liye.
- **Fleet Summary Bar:** Total Bots, Confirmed (joined) aur Selected count.
- **4-State Tracking + Filters:** Available / In Match / Off / Banned — stat cards
  ya filter chips pe click karke filter karo, active filter highlight hota hai.
- **Search:** Guest UID, Ingame UID, account_id ya Ingame Name se search hota hai.
- **Launcher:** Map code (running map ke saath live shown), Repeat joins presets
  (100 / 320 / 600) + slider, Match duration presets (`1m`, `3m`, `5m`, `10m`, `15m`)
  ya custom lifetime, rejoin delay, progress bar aur `START MATCH` / `STOP MATCH`.
  Running run ka map change karne par `Switch to new map (restart)` prompt aata hai.
- **Bulk Upload:** JSON (`[{uid,password}]` ya `{"accounts":[...]}`) aur `.txt`
  (`uid:password` lines) multiple files; merge mode me duplicate/banned UID skip hote hain.
- **JWT Check + Cleanup:** Threads select karke `JWT check` scan chalao, `Purge banned`
  se banned IDs hatao, `Delete all` double-confirm ke saath.
- **Console:** Live logs colour-coded, Clear button, Export `.log`.
- **Maps Web:** Header ke `Maps Web` link se same server ka `/maps` page khulta hai.
- **Performance:** Auto-uses `uvloop` on Linux VPS when installed (`pip install uvloop`),
  zero-dependency fallback on Termux/Windows. Mobile pe auto Eco mode (3D background band).

## Purani IDs wapas chahiye?
`accounts.json` me upload feature UI me hi hai (`Bulk upload JSON / .txt`) — **merge mode** hai:
nayi file upload karne par purani IDs rehti hain, sirf naye UID add hote hain
aur duplicate UID skip ho jata hai. File replace nahi hoti.
