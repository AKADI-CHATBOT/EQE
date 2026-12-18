# EQE — Evidence Qualification Engine

Estado: **PARTIAL** (Rama 2). Release actual: `releases/EQE_v1.9.2/`.

- EQE con 6 dimensiones independientes y Release Gate fail-closed
- `limits.py`: límites de frontera, Base64 estricto pre-decode
- Tests: 18/18 en sandbox (B01-B14 + regresión EV-01 + fuzz del Gate)
- Verificador: `python3 tools/eqe_repo.py verify`

No es producción ni linaje canónico v1.7.4/v1.8.0 (ausentes, [KU]).
