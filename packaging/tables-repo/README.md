# Wolf CE shared tables

Cheat tables for [Wolf CE](https://github.com/wolfyrion/Wolf-CE), shared by
the people who made them. Wolf CE lists them in **File > Browse Shared
Tables...**, where you can search by game and download one with a click.

These tables are for single-player games. Tables for online games or for
getting past an anti-cheat system are not accepted.

## Using a table

In Wolf CE: File > Browse Shared Tables..., pick a table, Download. It is
saved in your tables folder and opened when you say so. Its scripts ask
before they run, like those of any table.

By hand: every table is a plain text file under [`tables/`](tables), one
folder per game. `index.json` is the list Wolf CE reads.

## How tables are checked

Every table is read by `wolfce-cli table-review` before it is listed. The
review runs nothing. It holds a table back for a person to look at when a
script in it:

- starts a program or a shell command,
- reads or writes files, or writes Wolf CE's own memory,
- uses the network,
- loads a library into the game or into Wolf CE,
- hides what it does (encoded code run at run time, compiled Lua),

or when the file is not plain text, carries files inside it, or is larger
than 4 MiB. A held table is listed only after a maintainer has read it; its
checksum is then in [`approved.txt`](approved.txt), and Wolf CE shows what
the review found before you open it.

A pull request is merged by a maintainer. When the maintainers switch it
on, one that passed the review, only adds new tables, and comes from
someone who has had a table accepted before is merged by itself. A first
table, and any change to a table that is already listed, waits for a
person.

A check like this cannot prove that a table is harmless. A table changes a
game's memory: that is what it is for. Read a script before you switch it
on if you want to be sure, and report a table that does harm.

## Sharing a table

1. In Wolf CE, File > Share Table... writes a copy without your personal
   details (your home folder, your favorites).
2. Fork this repository and put the copy in `tables/<game>/` (lower case,
   dashes for spaces: `tables/hollow-knight/`). `.CT` and `.wce` files are
   accepted.
3. For a new game, add `tables/<game>/game.json`:

   ```json
   {
     "game": "Hollow Knight",
     "steam_app_id": 367520,
     "processes": ["hollow_knight.x86_64", "hollow_knight.exe"],
     "tables": {
       "hollow-knight.CT": { "title": "Health, geo, soul", "author": "you", "game_version": "1.5.78" }
     }
   }
   ```

   `processes` are the names the game runs under; Wolf CE uses them to show
   the tables of the game you have open. The `tables` part is optional.
4. Open a pull request. The check runs by itself and says what it found.

Only share tables you made, or whose author allows it. By sharing a table
you agree that it may be used, changed and shared again by anyone (the MIT
licence in [LICENSE](LICENSE)).

## Reporting and asking

- A table that does harm or does not work: open an
  [issue](../../issues/new/choose).
- A table you wish existed: ask in [Discussions](../../discussions).

Wolf CE and this list are not affiliated with Cheat Engine or with any
game's maker.
