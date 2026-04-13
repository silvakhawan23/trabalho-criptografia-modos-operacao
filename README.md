# Trabalho Segurança — Modos de Operação (AES/DES/3DES) + RSA adaptado

## Requisitos
- Python 3.10+
- Dependências em `requirements.txt`

## Estrutura
- `src/` código
- `data/input/` arquivos gerados
- `data/output/` cifrados/decifrados
- `results/` CSV de benchmarks e figuras
- `report/` relatório e artefatos finais

## Comandos (exemplos)
```bash
python -m src.main generate --types txt csv json xml bmp --sizes 1KB 10KB
python -m src.main encrypt --algo AES-256 --mode CBC --in data/input/txt/txt_random_1KB.bin
python -m src.main decrypt --in data/output/encrypted/txt_random_1KB.bin.enc
python -m src.main bench --sizes 1KB 10KB --types txt csv json xml bmp
python -m src.main plot
```

> Observação: RSA é acadêmico aqui e é automaticamente limitado (por padrão) a arquivos <= 10MB.
