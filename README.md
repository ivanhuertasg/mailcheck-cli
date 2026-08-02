# mailcheck

Verificador de emails por línea de comandos con scoring, comprobación MX/SMTP y detección de cuentas de rol y dominios desechables.

## Instalación

```bash
pip install -e .
```

O con pipx:

```bash
pipx install .
```

## Uso

```bash
# Verificar un email
mailcheck check juan@empresa.com

# Verificar una lista en masa (CSV con columna de email)
mailcheck bulk lista.csv -o resultados.csv --no-smtp --workers 20

# Subir los válidos a Mailrelay
mailcheck push-mailrelay resultados.csv --api-key $MAILRELAY_API_KEY --group-id 42 --filter valid
```

Flags principales:

- `--no-smtp`: desactiva la comprobación SMTP (solo DNS/MX).
- `--strict`: los resultados risky se cuentan como inválidos en el resumen.
- `--workers N`: número de verificaciones en paralelo (default 20).
- `--filter valid|valid+risky|all`: filtro de estados a subir en push-mailrelay.

## Scoring

| status  | reason                              | score |
|---------|-------------------------------------|-------|
| invalid | invalid_format                      | 0     |
| invalid | placeholder                         | 10    |
| invalid | disposable                          | 5     |
| invalid | missing_mx                          | 0     |
| risky   | role_account_without_domain_match   | 40    |
| valid   | role_account_on_company_domain      | 90    |
| risky   | free_email_domain                   | 65    |
| valid   | ok                                  | 100   |

## Columnas en bulk

Cada email procesado en masa recibe las columnas: `mc_status`, `mc_reason`, `mc_score`, `mc_catch_all`.

## Exit codes

- `0`: todos válidos
- `1`: hay resultados risky
- `2`: hay resultados inválidos

## Docker

```bash
docker build -t mailcheck .
docker run --rm -v $(pwd):/app mailcheck check juan@empresa.com
```

## Tests

```bash
pytest
```
