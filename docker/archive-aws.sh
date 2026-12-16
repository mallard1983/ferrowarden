#!/bin/sh
# The AWS CLI of the test stack's audit archive (docker-compose.test.yml:
# archive-setup and archive-aws). The first argument names the identity of the
# archive store that the call is made as: admin, writer or reader. Their key
# pairs are test files in /secrets, read here and handed to the CLI through its
# environment, never printed. The rest is the CLI's own command line, or
# `setup` (as admin): create the archive's bucket with Object Lock enabled,
# unless it exists. TLS is verified with the internal CA, always.
set -eu

role="$1"
shift
case "$role" in
    admin | writer | reader) ;;
    *) echo "archive-aws: the identity must be admin, writer or reader" >&2; exit 2 ;;
esac
if [ "$role" = "writer" ]; then
    id_file=/secrets/archive_s3_access_key_id
    key_file=/secrets/archive_s3_secret_access_key
else
    id_file="/secrets/archive_${role}_access_key_id"
    key_file="/secrets/archive_${role}_secret_access_key"
fi
AWS_ACCESS_KEY_ID="$(cat "$id_file")"
AWS_SECRET_ACCESS_KEY="$(cat "$key_file")"
export AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY
export AWS_DEFAULT_REGION=us-east-1
export AWS_CA_BUNDLE=/ca-public/ca.crt
export AWS_PAGER=""
endpoint="https://seaweedfs:9000"
bucket="ferrowarden-audit"

if [ "${1:-}" = "setup" ]; then
    if aws --endpoint-url "$endpoint" s3api head-bucket --bucket "$bucket" > /dev/null 2>&1; then
        echo "archive-setup: bucket $bucket exists"
    else
        aws --endpoint-url "$endpoint" s3api create-bucket --bucket "$bucket" \
            --object-lock-enabled-for-bucket > /dev/null
        echo "archive-setup: created bucket $bucket with Object Lock"
    fi
    # Object Lock must really be on: the archive refuses nothing otherwise,
    # and a bucket without it would hold objects that can be deleted.
    aws --endpoint-url "$endpoint" s3api get-object-lock-configuration --bucket "$bucket" \
        --query 'ObjectLockConfiguration.ObjectLockEnabled' --output text | grep -qx Enabled
    echo "archive-setup: Object Lock is enabled"
    exit 0
fi

exec aws --endpoint-url "$endpoint" "$@"
