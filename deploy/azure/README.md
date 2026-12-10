# Deploy GuardianAngel on Azure

One Ubuntu VM with a managed disk, HTTPS by Caddy, and the root key wrapped by **Azure Key Vault** through the VM's system-assigned managed identity. No client secrets are created or stored.

Prerequisites: the [Azure CLI](https://learn.microsoft.com/cli/azure/install-azure-cli) (`az login`), and a DNS name you control.

## 1. Resource group, Key Vault and key

```bash
RG=guardianangel LOC=canadacentral KV=ga-kv-$RANDOM
az group create -n $RG -l $LOC
az keyvault create -n $KV -g $RG -l $LOC --enable-rbac-authorization true \
  --enable-purge-protection true --retention-days 90
az role assignment create --assignee "$(az ad signed-in-user show --query id -o tsv)" \
  --role "Key Vault Crypto Officer" --scope "$(az keyvault show -n $KV --query id -o tsv)"
KEY_ID=$(az keyvault key create --vault-name $KV -n guardianangel --kty RSA --size 3072 \
  --ops wrapKey unwrapKey --query key.kid -o tsv)
KEY_ID=${KEY_ID%/*}    # drop the version: GuardianAngel records the version it used
```

Purge protection stops anyone — including an attacker with your credentials — from permanently deleting the key.

## 2. VM with a managed identity

Edit `deploy/cloud-init.yaml` (domain and release tag), then:

```bash
az vm create -g $RG -n guardianangel --image Ubuntu2404 --size Standard_D2s_v5 \
  --assign-identity --custom-data deploy/cloud-init.yaml \
  --os-disk-size-gb 64 --public-ip-sku Standard --nsg-rule NONE \
  --admin-username azureuser --generate-ssh-keys
az vm open-port -g $RG -n guardianangel --port 443 --priority 100
az vm open-port -g $RG -n guardianangel --port 80  --priority 110   # certificate issuance

PRINCIPAL=$(az vm show -g $RG -n guardianangel --query identity.principalId -o tsv)
az role assignment create --assignee-object-id $PRINCIPAL --assignee-principal-type ServicePrincipal \
  --role "Key Vault Crypto User" --scope "$(az keyvault show -n $KV --query id -o tsv)/keys/guardianangel"
```

The role is scoped to the one key, and only allows cryptographic operations.

## 3. Finish in the console

1. Point your DNS name at the VM's public IP.
2. Read the bootstrap token: `sudo cat /root/guardianangel-bootstrap.txt` (via `az ssh vm` or Bastion), then delete the file.
3. Open `https://<your-domain>/app/`, create the admin and enrol MFA.
4. **Trust → Encryption → Azure Key Vault** → paste `$KEY_ID`.
5. **Create a recovery kit** and store it offline. Optionally remove the auto-unlock slot.

## Sign in with Entra ID

With GuardianAngel on Azure, add **Access → Sign-in → Microsoft Entra ID** (see the user guide). Use Entra Conditional Access to require MFA and compliant devices.

## Other Azure hosts

On AKS, use Workload Identity: GuardianAngel reads `AZURE_CLIENT_ID`, `AZURE_TENANT_ID` and `AZURE_FEDERATED_TOKEN_FILE`. On App Service or Container Apps it uses `IDENTITY_ENDPOINT`. Keep `/data` on a block disk (not Azure Files) because SQLite needs reliable file locking.
