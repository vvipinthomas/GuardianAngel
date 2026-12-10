# Deploy GuardianAngel on AWS

One EC2 instance with an encrypted EBS volume, HTTPS by Caddy, and the root key wrapped by **AWS KMS** through the instance profile. No access keys are created or stored.

Prerequisites: the [AWS CLI v2](https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html), a VPC subnet with internet access, and a DNS name you control.

## 1. KMS key and least-privilege role

```bash
REGION=us-east-1
KEY_ARN=$(aws kms create-key --region $REGION --description "GuardianAngel root key wrap" \
  --query KeyMetadata.Arn --output text)

cat > trust.json <<'EOF'
{ "Version": "2012-10-17", "Statement": [{ "Effect": "Allow",
  "Principal": { "Service": "ec2.amazonaws.com" }, "Action": "sts:AssumeRole" }] }
EOF
cat > kms.json <<EOF
{ "Version": "2012-10-17", "Statement": [{ "Effect": "Allow",
  "Action": ["kms:Encrypt", "kms:Decrypt"], "Resource": "$KEY_ARN",
  "Condition": { "StringEquals": { "kms:EncryptionContext:app": "guardianangel" } } }] }
EOF
aws iam create-role --role-name GuardianAngel --assume-role-policy-document file://trust.json
aws iam put-role-policy --role-name GuardianAngel --policy-name kms-wrap --policy-document file://kms.json
aws iam create-instance-profile --instance-profile-name GuardianAngel
aws iam add-role-to-instance-profile --instance-profile-name GuardianAngel --role-name GuardianAngel
```

The condition means the role can only use the key for GuardianAngel's encryption context.

## 2. Security group (HTTPS only)

```bash
SG=$(aws ec2 create-security-group --group-name guardianangel --description "GuardianAngel" \
  --vpc-id <your-vpc-id> --query GroupId --output text)
aws ec2 authorize-security-group-ingress --group-id $SG --protocol tcp --port 443 --cidr 0.0.0.0/0
aws ec2 authorize-security-group-ingress --group-id $SG --protocol tcp --port 80  --cidr 0.0.0.0/0   # certificate issuance
```

Use [Session Manager](https://docs.aws.amazon.com/systems-manager/latest/userguide/session-manager.html) instead of opening SSH.

## 3. Instance

Edit `deploy/cloud-init.yaml` (domain and release tag), then:

```bash
AMI=$(aws ssm get-parameter --region $REGION \
  --name /aws/service/canonical/ubuntu/server/24.04/stable/current/amd64/hvm/ebs-gp3/ami-id \
  --query Parameter.Value --output text)
aws ec2 run-instances --region $REGION --image-id $AMI --instance-type t3.large \
  --subnet-id <your-subnet-id> --security-group-ids $SG \
  --iam-instance-profile Name=GuardianAngel \
  --metadata-options HttpTokens=required,HttpPutResponseHopLimit=2 \
  --block-device-mappings 'DeviceName=/dev/sda1,Ebs={VolumeSize=60,VolumeType=gp3,Encrypted=true}' \
  --user-data file://deploy/cloud-init.yaml \
  --tag-specifications 'ResourceType=instance,Tags=[{Key=Name,Value=guardianangel}]'
```

`HttpTokens=required` enforces IMDSv2; a hop limit of 2 lets the container reach it.

## 4. Finish in the console

1. Point your DNS name at the instance's public IP (or an Elastic IP).
2. Read the bootstrap token: `sudo cat /root/guardianangel-bootstrap.txt` (via Session Manager), then delete the file.
3. Open `https://<your-domain>/app/`, create the admin and enrol MFA.
4. **Trust → Encryption → AWS KMS** → paste `$KEY_ARN`. GuardianAngel wraps the root key, unwraps it again to prove access, and saves the slot.
5. **Create a recovery kit** and store it offline. Optionally remove the auto-unlock slot so KMS is the only unattended way in.

Back up with EBS snapshots (AWS Backup) — snapshots contain only wrapped key material.
