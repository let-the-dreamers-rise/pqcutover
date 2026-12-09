# Opens the three backup-pin PRs from your GitHub account. Needs git and gh (logged in).
$ErrorActionPreference = "Stop"
# files are fetched with your gh login, so this works while the repo is still private
function Get-Up($path, $out) { gh api "repos/let-the-dreamers-rise/pqcutover/contents/upstream/$path" -H "Accept: application/vnd.github.raw" | Out-File -FilePath $out -Encoding utf8NoBOM }
$work = Join-Path $env:TEMP ("pqcutover-prs-" + (Get-Date -Format "yyyyMMddHHmmss"))
New-Item -ItemType Directory -Force $work | Out-Null
Set-Location $work
$me = gh api user --jq .login
$prs = @(
  @{repo="brave-intl/bat-go"; base="master"; patch="bat-go/0001-uphold-backup-pins.patch"; body="bodies/bat-go.md"; title="fix(uphold): add backup pins before GTS retires its P-256 WE1 intermediate"},
  @{repo="bitpay/bitpay-app"; base="master"; patch="bitpay-app.patch"; body="bodies/bitpay-app.md"; title="Add GTS root backup pins for bitpay.com before the P-256 CA switch"},
  @{repo="StellarSand/Password-Monitor"; base="main"; patch="Password-Monitor.patch"; body="bodies/Password-Monitor.md"; title="Add GTS Root R1 pin for api.pwnedpasswords.com (WE1 is being retired)"}
)
foreach ($p in $prs) {
  $name = $p.repo.Split("/")[1]
  Write-Host "== $($p.repo)"
  gh repo fork $p.repo --clone=false
  Start-Sleep -Seconds 5
  git clone --depth 1 -b $p.base "https://github.com/$($p.repo)" $name
  Set-Location $name
  git remote add fork "https://github.com/$me/$name"
  git checkout -b pq-backup-pins
  gh api "repos/let-the-dreamers-rise/pqcutover/contents/upstream/$($p.patch)" -H "Accept: application/vnd.github.raw" > "$work\$name.patch.tmp"
  [IO.File]::WriteAllText("$work\$name.patch", ((Get-Content -Raw "$work\$name.patch.tmp") -replace "`r`n", "`n"))
  gh api "repos/let-the-dreamers-rise/pqcutover/contents/upstream/$($p.body)" -H "Accept: application/vnd.github.raw" > "$work\$name.md"
  git apply "$work\$name.patch"
  git add -A
  git commit -m $p.title
  git push -u fork pq-backup-pins
  gh pr create --repo $p.repo --base $p.base --head "${me}:pq-backup-pins" --title $p.title --body-file "$work\$name.md"
  Set-Location $work
}
Write-Host "Done. Paste the three PR links back into the thread."
