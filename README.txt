XNFxMIDX - CRAFTTERMUX
==============================================

CRAFTTERMUX package - match playing.

Accounts `accounts.json` me generated guest accounts hain (uid/password).
Isi folder me package kholo, phir chalao.

------------------------------
TERMUX QUICK START
------------------------------
1) Ye `CRAFTTERMUX.zip` Termux ke kaam aane wali file me rakho
   (example: Downloads folder), phir Termux me storage permission do ek baar:

    termux-setup-storage

2) Paste karo:

    cd ~
    pkg update -y
    pkg install -y python unzip
    unzip -o ~/storage/downloads/CRAFTTERMUX.zip -d ~
    cd ~/CRAFTTERMUX
    pip install -r requirements.txt
    python3 app.py

Zip kaha downloaded hai wahan `~/storage/downloads/CRAFTTERMUX.zip`
ko apne actual path se change kar lena.

Ya zip already `~` me hai to:

    cd ~
    pkg update -y
    pkg install -y python unzip
    unzip -o CRAFTTERMUX.zip
    cd CRAFTTERMUX
    pip install -r requirements.txt
    python3 app.py

Run phir se:

    cd ~/CRAFTTERMUX && python3 app.py

------------------------------
MENU
------------------------------
Termux me sirf ye dikhega:
    2) START MATCH    - BOTS generated accounts match khelenge
    3) MAP TIME       - seconds me, default 320 (Enter)
    4) DELAY MATCH    - seconds me, default 320 (Enter)
    5) BOTS           - kitne match khelenge, utne hi bots
    6) ENTER MAP CODE - jo map code daloge, bots usi map pe khelenge
    0) EXIT

Jaise hi `python3 app.py` chalega, screen clear hoke ONLY boxed menu dikhega:
menu har baar re-display par screen clear karke updated values ke saath aata hai.
Koi bada banner / pixel art launch screen par nahi dikhta.


------------------------------
FILES
------------------------------
app.py          Termux console (clear screen + boxed XNFxMIDX menu only)
engine.py       match launcher (login -> MATCH-START -> UDP join/ping)
protocol.py     wire/crypto/login helpers + XNFxMIDX logging
constants.py    protocol constants + MATCH-START templates
accounts.json   generated guest accounts (uid/password)
requirements.txt pip packages
start.sh        `bash start.sh` launcher

Use only accounts you own; accounts.json is sensitive. No web UI.
