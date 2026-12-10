#!/usr/bin/env bash
# Deploy (or destroy) the CyberTron console on AWS with CloudFormation.
# Designed for AWS CloudShell (aws CLI preinstalled & authenticated), works anywhere with aws CLI v2.
# On first run the current Ubuntu 24.04 AMI is pinned; updates only change the flags you pass.
#
#   ./deploy/aws/deploy.sh [--stack cybertron] [--region eu-west-3] [--domain D]
#                          [--instance-type t3.small] [--repo owner/repo] [--branch main]
#   ./deploy/aws/deploy.sh --destroy [--stack cybertron] [--region R]
set -euo pipefail

if (( BASH_VERSINFO[0] < 4 )); then
  echo "deploy: needs bash >= 4 (AWS CloudShell has it; on macOS: brew install bash)." >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TEMPLATE="$SCRIPT_DIR/cybertron-console.yaml"

STACK="cybertron"
REGION="${AWS_REGION:-${AWS_DEFAULT_REGION:-}}"
DESTROY=0
# Only parameters given on the command line are sent on an update; everything else keeps the
# stack's current value (so an update never silently resets the domain or the pinned AMI).
declare -A SET=()
UBUNTU_AMI_PARAM="/aws/service/canonical/ubuntu/server/24.04/stable/current/amd64/hvm/ebs-gp3/ami-id"

usage() { sed -n '2,8p' "$0" | sed 's/^# \{0,1\}//'; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --stack) STACK="$2"; shift 2 ;;
    --region) REGION="$2"; shift 2 ;;
    --domain) SET[DomainName]="$2"; shift 2 ;;
    --instance-type) SET[InstanceType]="$2"; shift 2 ;;
    --repo) SET[GitHubRepo]="$2"; shift 2 ;;
    --branch) SET[Branch]="$2"; shift 2 ;;
    --destroy) DESTROY=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "deploy: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

command -v aws >/dev/null 2>&1 || { echo "deploy: aws CLI not found (use AWS CloudShell)." >&2; exit 1; }

AWS=(aws)
[[ -n "$REGION" ]] && AWS+=(--region "$REGION")

if [[ "$DESTROY" -eq 1 ]]; then
  echo "Deleting stack '$STACK' (instance, volume, Elastic IP - all data is lost)..."
  "${AWS[@]}" cloudformation delete-stack --stack-name "$STACK"
  "${AWS[@]}" cloudformation wait stack-delete-complete --stack-name "$STACK"
  echo "Stack '$STACK' deleted."
  exit 0
fi

if "${AWS[@]}" cloudformation describe-stacks --stack-name "$STACK" >/dev/null 2>&1; then
  echo "Updating existing stack '$STACK' (${REGION:-default region})..."
else
  # First deployment: pin today's Ubuntu 24.04 AMI. Later updates keep this value, so a new
  # Canonical image never forces CloudFormation to replace the server (and its data).
  ami="$("${AWS[@]}" ssm get-parameter --name "$UBUNTU_AMI_PARAM" --query Parameter.Value --output text)"
  SET[ImageId]="$ami"
  echo "Creating stack '$STACK' (${REGION:-default region}) with Ubuntu 24.04 AMI $ami..."
fi

overrides=()
for key in "${!SET[@]}"; do overrides+=("$key=${SET[$key]}"); done

deploy_args=(
  --stack-name "$STACK"
  --template-file "$TEMPLATE"
  --capabilities CAPABILITY_IAM
  --no-fail-on-empty-changeset
)
if [[ ${#overrides[@]} -gt 0 ]]; then
  deploy_args+=(--parameter-overrides "${overrides[@]}")
fi
"${AWS[@]}" cloudformation deploy "${deploy_args[@]}"

echo
echo "Stack outputs:"
"${AWS[@]}" cloudformation describe-stacks --stack-name "$STACK" \
  --query 'Stacks[0].Outputs[].[OutputKey,OutputValue]' --output table

cat <<'EOF'

The server is now installing Docker and building the console. First boot takes ~5-8 minutes.
Then open ConsoleUrl, register an account and click "Add device".
Follow progress:  aws ssm start-session --target <InstanceId>   then   sudo tail -f /var/log/cybertron-bootstrap.log
EOF
