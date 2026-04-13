$ErrorActionPreference = "Stop"

function Run($cmd) {
  Write-Host ">> $cmd" -ForegroundColor DarkGray
  Invoke-Expression $cmd
  if ($LASTEXITCODE -ne 0) { throw "Falhou (exit code $LASTEXITCODE): $cmd" }
}

Write-Host "== CHECK ENV (.venv) ==" -ForegroundColor Cyan
Run 'where python'
Run 'python -c "import sys; print(sys.executable)"'
Run 'python -c "from Crypto.Hash import SHA256; print(''Crypto OK'')"'

Write-Host "== CLEAN (results only) ==" -ForegroundColor Cyan
Remove-Item -Force          .\results\benchmarks.csv  -ErrorAction SilentlyContinue
Remove-Item -Recurse -Force .\results\figures\*       -ErrorAction SilentlyContinue

Write-Host "== GENERATE (inputs for RSA demo) ==" -ForegroundColor Cyan
# Mantém pequeno porque RSA é lento e tem limite por bloco.
Run 'python -m src.main generate --sizes 1KB 10KB --types txt csv'

Write-Host "== BENCH RSA (ECB/CBC/CTR) - pequeno, sem travar ==" -ForegroundColor Cyan
# A chave aqui é habilitar RSA com um limite > 0:
# - 10240 bytes = permite rodar RSA até 10KB (ajuste se quiser)
Run 'python -m src.main bench --sizes 1KB 10KB --types txt csv --reps 1 --rsa-max-bytes 10240'

Write-Host "== SHOW RSA LINES IN CSV ==" -ForegroundColor Cyan
if (Test-Path .\results\benchmarks.csv) {
  Select-String -Path .\results\benchmarks.csv -Pattern "RSA" | Select-Object -First 30
} else {
  Write-Host "benchmarks.csv nao foi gerado. Verifique a saida do bench." -ForegroundColor Yellow
}

Write-Host "== PLOT ==" -ForegroundColor Cyan
$env:MPLBACKEND="Agg"
Run 'python -m src.main plot'

Write-Host "== DONE ==" -ForegroundColor Green
Write-Host "CSV:     .\results\benchmarks.csv" -ForegroundColor Green
Write-Host "FIGURES: .\results\figures\" -ForegroundColor Green