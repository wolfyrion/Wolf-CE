# Shared tables

File > Browse Shared Tables... lists tables other people shared and
downloads one with a click. The list lives in a public repository,
`wolfyrion/Wolf-CE-tables`; Wolf CE reads its `index.json`.

## Using the window

- **Search** looks in the game's name, the table's title and its author.
- **Only for (the open game)** is ticked when a game is open: the list
  then shows that game's tables. A table is that game's when its Steam app
  ID is the same, when one of its process names is the program's (a
  Windows game with or without `.exe`), or when the titles are the same.
  Untick it to search every game.
- **Download** fetches the table, keeps it only when its size and SHA-256
  are the ones the list names and it is plain text, and saves it in your
  tables folder (`~/.local/share/WolfCE/tables`). A file of the same name is
  never overwritten: the same table again is the same file, another file of
  that name gets a number.
- Wolf CE then asks whether to open it. When the review found something in
  the table (see below) and a maintainer let it into the list anyway, what
  was found is shown first.

Nothing is run by downloading or opening a table. Its Lua and Auto
Assembler scripts ask before they run, as those of any table do.

## What goes over the network

Opening the window asks for one file, the list, over https from
`raw.githubusercontent.com`. Download asks for the one table you chose,
from the same repository. Nothing about you, your games or your searches
is sent: the search runs on your PC. Wolf CE asks no other address, and a
list that names a file outside the repository's `tables/` folder is
refused whole.

## The review

`wolfce-cli table-review FILE` reads a table without running it and holds
it for a person when a script in it:

| Finding | Examples |
| --- | --- |
| starts a program | `shellExecute`, `os.execute`, `io.popen`, `createProcess` |
| touches files or Wolf CE's own memory | `io.open`, `os.remove`, `saveToFile`, `writeRegionToFile`, `dofile`, `writeBytesLocal` |
| uses the network | `getInternet`, `getURL`, `require 'socket'`, `connectToCEServer` |
| loads a library | `injectDLL`, `loadlibrary(...)` and `{$c}` in Auto Assembler, `require 'ffi'` |
| hides what it does | code run from a long encoded string, text written as number escapes, compiled Lua, `decodeFunction` |

and when the file is not plain text, carries files inside it (Cheat
Engine's `<Files>` section), or is larger than 4 MiB. It prints one line
per finding with the cheat it is in, and returns 1; `--json` gives the
same as JSON.

The review is a filter for a maintainer's attention, not a proof. It reads
names, so a table can be held for code that is harmless, and code written
to slip past it is possible. That is why a held table needs a person, and
why scripts ask before they run in any case. Reading and writing the
game's memory is not a finding: it is what a table is for.

## For the list's maintainer

- `wolfce-cli table-catalog FOLDER --approved approved.txt` writes the
  list of a repository: every `.CT` and `.wce` under
  `tables/<game>/` that the review passes, or whose SHA-256 is in
  `approved.txt`, with the game's name and process names from the folder's
  `game.json`. It says which tables it left out and why.
- `wolfce-cli table-search index.json words... [--process NAME]` searches a
  list as the window does.
- `packaging/tables-repo/` is the repository's template: its README, the
  pull request check (`review.yml`, no secrets, read-only), the job that
  writes the list after a merge (`index.yml`), the report form, and
  `automerge.yml`: off until the repository variable `AUTO_MERGE` is
  `true`; then a pull request that passed the review, only adds new
  tables and comes from an author with an earlier merged one is merged by
  itself (a change to a listed table always waits for a maintainer).
  That job has write access and therefore never checks out the pull
  request: it only asks GitHub's API.
  `tools/tables-repo-init.sh DEST` copies it into a new folder. It creates
  and pushes nothing.
