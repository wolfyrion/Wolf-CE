# Sample tables for the table corpus

Tables written for Wolf CE (MIT, as the project) that CI runs through
`wolfce-cli table-corpus test/tables --min-score 100`: every Auto Assembler
section must pass the syntax check (each instruction assembled with stand-in
addresses), and every Lua chunk must compile, call functions this build has
and look up symbols the table registers. Nothing in them runs.

They cover the common shapes of community tables: a code injection with
`define`, `assert` and `(float)` data; AOB scans with `{$try}`; a hook in a
32-bit program; and Lua that registers a symbol for pointer records. Add a
table here when a new shape of script should keep working. Community tables
stay out of the repository unless their licence allows it; run the same
command on your own tables folder.
