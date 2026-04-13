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

Write-Host "== CLEAN ==" -ForegroundColor Cyan
Remove-Item -Recurse -Force .\data\input\*            -ErrorAction SilentlyContinue
Remove-Item -Recurse -Force .\data\output\*           -ErrorAction SilentlyContinue
Remove-Item -Force          .\results\benchmarks.csv  -ErrorAction SilentlyContinue
Remove-Item -Recurse -Force .\results\figures\*       -ErrorAction SilentlyContinue

Write-Host "== GENERATE (1KB TXT + BMP) ==" -ForegroundColor Cyan
Run 'python -m src.main generate --sizes 1KB --types txt bmp'

Write-Host "== TXT: ENCRYPT/DECRYPT (AES-256 CBC) + VERIFY ==" -ForegroundColor Cyan
$txt = (Get-ChildItem .\data\input\txt -File | Sort-Object LastWriteTime -Descending | Select-Object -First 1).FullName
Write-Host "TXT INPUT -> $txt" -ForegroundColor DarkGray

Run "python -m src.main encrypt --algo AES-256 --mode CBC --in `"$txt`""

$encTxt = (Get-ChildItem .\data\output\encrypted -File |
           Sort-Object LastWriteTime -Descending |
           Select-Object -First 1).FullName
Write-Host "TXT ENCRYPTED -> $encTxt" -ForegroundColor DarkGray

Run "python -m src.main decrypt --in `"$encTxt`" --verify `"$txt`""

Write-Host "== BMP: ECB vs CBC (visual de padrões) ==" -ForegroundColor Cyan
$bmp = (Get-ChildItem .\data\input\bmp -File | Sort-Object LastWriteTime -Descending | Select-Object -First 1).FullName
Write-Host "BMP INPUT -> $bmp" -ForegroundColor DarkGray

Run "python -m src.main encrypt --algo AES-256 --mode ECB --in `"$bmp`""
Run "python -m src.main encrypt --algo AES-256 --mode CBC --in `"$bmp`""

Write-Host "== BENCH (leve, sem RSA) ==" -ForegroundColor Cyan
Run 'python -m src.main bench --sizes 1KB --types txt bmp --reps 1 --rsa-max-bytes 0'

Write-Host "== PLOT ==" -ForegroundColor Cyan
$env:MPLBACKEND="Agg"
Run 'python -m src.main plot'

Write-Host "== DONE ==" -ForegroundColor Green
Write-Host "CSV:     .\results\benchmarks.csv" -ForegroundColor Green
Write-Host "FIGURES: .\results\figures\" -ForegroundColor Green