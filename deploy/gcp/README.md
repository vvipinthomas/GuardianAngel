# Deploy GuardianAngel on Google Cloud

One Compute Engine VM with a persistent disk, HTTPS by Caddy, and the root key wrapped by **Cloud KMS** through the VM's attached service account. No service-account keys are created or stored.

Prerequisites: the [gcloud CLI](https://cloud.google.com/sdk/docs/install) (`gcloud auth login`), a project, and a DNS name you control.

## 1. Key ring, key and service account

```bash
PROJECT=$(gcloud config get-value project) REGION=northamerica-northeast1 ZONE=${REGION}-a
gcloud services enable cloudkms.googleapis.com compute.googleapis.com
gcloud kms keyrings create guardianangel --location $REGION
gcloud kms keys create root --keyring guardianangel --location $REGION --purpose encryption \
  --rotation-period 90d --next-rotation-time "$(date -u -d '+90 days' +%Y-%m-%dT%H:%M:%SZ)"
gcloud iam service-accounts create guardianangel --display-name "GuardianAngel"
SA=guardianangel@$PROJECT.iam.gserviceaccount.com
gcloud kms keys add-iam-policy-binding root --keyring guardianangel --location $REGION \
  --member serviceAccount:$SA --role roles/cloudkms.cryptoKeyEncrypterDecrypter
KEY_NAME=projects/$PROJECT/locations/$REGION/keyRings/guardianangel/cryptoKeys/root
```

The service account can use only this one key. Rotation is safe: Cloud KMS keeps old versions for decryption.

## 2. Firewall and VM

Edit `deploy/cloud-init.yaml` (domain and release tag), then:

```bash
gcloud compute firewall-rules create guardianangel-https --allow tcp:80,tcp:443 --target-tags guardianangel
gcloud compute instances create guardianangel --zone $ZONE --machine-type e2-standard-2 \
  --image-family ubuntu-2404-lts-amd64 --image-project ubuntu-os-cloud \
  --boot-disk-size 64GB --boot-disk-type pd-balanced --shielded-secure-boot \
  --service-account $SA --scopes cloud-platform --tags guardianangel \
  --metadata-from-file user-data=deploy/cloud-init.yaml
```

Use IAP TCP forwarding (`gcloud compute ssh --tunnel-through-iap`) instead of opening SSH.

## 3. Finish in the console

1. Point your DNS name at the VM's external IP (reserve it as static).
2. Read the bootstrap token: `sudo cat /root/guardianangel-bootstrap.txt`, then delete the file.
3. Open `https://<your-domain>/app/`, create the admin and enrol MFA.
4. **Trust → Encryption → Google Cloud KMS** → paste `$KEY_NAME`.
5. **Create a recovery kit** and store it offline. Optionally remove the auto-unlock slot.

## Sign in with Google

Add **Access → Sign-in → OpenID Connect provider** with issuer `https://accounts.google.com`, an OAuth client from *APIs & Services → Credentials*, and your Workspace domain in *Allowed email domains*.

## GKE

Use Workload Identity Federation for GKE and `deploy/kubernetes/guardianangel.yaml`; GuardianAngel gets tokens from the GKE metadata server. Keep `/data` on a persistent disk, not Filestore.
