# Scope drop-folder

Download a program's scope here (HackerOne CSV/JSON export, or a plain host
list as .txt), then load it in the Erebus console by name:

```
scopes                                   # list what's here
scope import deriv                       # deriv.csv / deriv.json / deriv.txt
engagement new hackerone deriv deriv     # open a full engagement from it
```

This folder is mounted into the container at /data/scopes (EREBUS_SCOPES).
Scope files are engagement data and are gitignored — only this README and
.gitkeep are tracked.
