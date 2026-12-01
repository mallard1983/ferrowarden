# ferrowarden-ui-admin: may administer Ferrowarden through the admin UI.
# Replace secret/ and agents/ with vault.kv.mount and vault.kv.prefix.
path "secret/data/agents/.ferrowarden-admin" {
  capabilities = ["update"]
}
