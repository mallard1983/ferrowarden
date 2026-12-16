# age test kit: hybrid vectors

Copied unchanged from the age test kit, <https://github.com/C2SP/CCTV/tree/main/age/testdata>
(the files named `hybrid*`). Its licence allows copying without attribution.

Two vectors are not here: `hybrid_x25519_arg` needs an X25519 identity and
`hybrid_multiple_recipients` is zlib-compressed. Ferrowarden only writes
`mlkem768x25519` stanzas, so neither is a case it handles.
