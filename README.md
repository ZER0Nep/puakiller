# PUA Killer

A brainless script for removing PUA, made for the brainless masses who install them.

<!-- stats:start -->
[![Total fetches](https://img.shields.io/badge/total%20fetches-254-2ea44f)](https://script.nep.red/stat)
<!-- stats:end -->

## Run in PowerShell

Cleanup starts immediately and removes Kingsoft/WPS Office and its local data, including WPS Cloud Files. Running as SYSTEM covers all user profiles.

```powershell
irm "https://script.nep.red/?nocache=$([guid]::NewGuid())" -Headers @{'Cache-Control'='no-cache, no-store';Pragma='no-cache'} | iex
```

### Download to Temp and run

```powershell
$u="https://script.nep.red/?nocache="+(-join ((65..90)+(97..122)+(48..57)|Get-Random -Count 32|%{[char]$_}))
$p="$env:TEMP\PUAKILLER.ps1"
irm $u -Headers @{'Cache-Control'='no-cache, no-store';Pragma='no-cache'} -OutFile $p
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $p
```

### Pastebin.ai fallback

On a machine that can reach `script.nep.red`, create a 10-minute paste.

```bash
nonce=$(tr -dc 'A-Za-z0-9' </dev/urandom | head -c 32)
u="https://script.nep.red/?nocache=$nonce"
p="./PUAKILLER.ps1"

curl --fail --location \
  -H 'Cache-Control: no-cache, no-store' \
  -H 'Pragma: no-cache' \
  --output "$p" \
  "$u"

file="./PUAKILLER.ps1"

response=$(
  python3 -c '
import json,sys
print(json.dumps({
    "content": open(sys.argv[1]).read(),
    "title": "script.ps1",
    "language": "powershell",
    "visibility": "unlisted",
    "expiration": "10m"
}))
' "$file" |
  curl -sS -X POST \
    "https://pastebin.ai/api/v1/pastes" \
    -H "Content-Type: application/json" \
    --data-binary @-
)

echo "$response"
```

Print the raw URL in the same shell.

```bash
raw_url=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["raw_url"])' <<< "$response")

echo "$raw_url"
```
