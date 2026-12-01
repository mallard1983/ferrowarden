# Ferrowarden, read-only.
path "secret/metadata/agents/*" {
  capabilities = ["read", "list"]
}
path "secret/data/agents/*" {
  capabilities = ["read"]
}

# What Ferrowarden asks about itself. They are in the default policy; they are
# listed here so that a token created without it (token_no_default_policy) works.
path "sys/internal/ui/mounts/secret" {
  capabilities = ["read"]
}
path "sys/capabilities-self" {
  capabilities = ["update"]
}
path "auth/token/lookup-self" {
  capabilities = ["read"]
}
path "auth/token/renew-self" {
  capabilities = ["update"]
}
path "auth/token/revoke-self" {
  capabilities = ["update"]
}

# Ferrowarden, read plus create and rotate under the managed prefix.
path "secret/data/agents/managed/*" {
  capabilities = ["create", "update", "read"]
}
path "secret/metadata/agents/managed/*" {
  capabilities = ["read", "list", "patch"]
}
