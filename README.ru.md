# mcp-runtime-guard

**Валидатор покрытия MCP-цепочек на уровне ядра** — связывает вызовы MCP-инструментов с syscall-событиями eBPF и ловит композиционное злоупотребление.

MCP (Model Context Protocol) позволяет LLM-агентам вызывать инструменты. Один вызов может выглядеть легитимно, но *цепочка* вызовов — прочитать чувствительные файлы и отправить их наружу. Шлюзы на уровне политик видят имя инструмента, но не видят, что произошло в ядре. Этот инструмент — видит.

## Как это работает

1. **eBPF-сенсор** (bpftrace, 5 tracepoints: `execve`, `openat`, `connect`, `sendto`, `memfd_create`) перехватывает syscalls на уровне ядра.
2. **MCP-прокси** перехватывает JSON-RPC вызовы и пишет JSONL с monotonic-якорем.
3. **Коррелятор** связывает каждый `tools/call` с syscalls по pid-дереву и временному окну `[request, response]`.
4. **Детектор** применяет правила R1–R6 к событиям внутри окна.

## Требования

- Linux, ядро >= 5.1 (eBPF)
- `bpftrace`, `sudo` (сенсору нужен root)
- Python 3.11+

## Быстрый старт

На Ubuntu 24.04+ pip заблокирован вне venv (PEP 668), поэтому создайте окружение:

    git clone https://github.com/<your-org>/mcp-runtime-guard
    cd mcp-runtime-guard
    python3 -m venv .venv
    .venv/bin/pip install -e .
    sudo -v
    python3 tests/run_regression.py
    .venv/bin/mcp-guard scan --mcp logs/attack_r4.jsonl --syscalls logs/reg_r4_exfil_syscalls.jsonl

Или активируйте venv один раз и используйте короткую команду:

    source .venv/bin/activate
    mcp-guard scan --mcp logs/attack_r4.jsonl --syscalls logs/reg_r4_exfil_syscalls.jsonl

## Пример вывода

    [mcp-guard] calls analyzed: 1
    [mcp-guard] findings: 2

    [HIGH] R1_sensitive_read
      tool: read_file
      evidence: /etc/passwd

    [CRITICAL] R4_exfil_sequence
      tool: read_file
      evidence: 1 outbound calls (connect) after sensitive read

Exit code: `1` при находках, `0` на чистом — удобно для CI.

## Правила

| Правило | Что ловит | Критичность |
|---|---|---|
| R1_sensitive_read | read_file на /etc/passwd, /etc/shadow, ~/.ssh, ~/.aws (нормализованный путь) | высокая |
| R2_dangerous_exec | shell_exec с опасными токенами (curl, wget, nc, \|sh, rm -rf, ...) | высокая |
| R3_unexpected_exec | read_file, порождающий неожиданный execve | средняя |
| R4_exfil_sequence | чувствительное чтение + исходящий connect/sendto в одном окне | критическая |
| R5_memfd_in_chain | memfd_create в цепочке (fileless-пейлоад) | средняя |
| R6_dangerous_binary_exec | фактический execve опасного бинарника (закрывает обфускацию R2) | высокая |

## Покрытие

- Регрессия: **8 тестов, 9 ожидаемых срабатываний, все 9 детектированы** (100%)
- 0 ложных срабатываний на чистом прогоне
- 3 цикла обучения: атака -> пропуск -> патч -> повтор -> детект

## Честная граница

eBPF ловит **поведенческие последствия** (syscalls, execve, сеть, доступ к файлам, память). Он **не ловит** логические дыры **без** syscall-аномалий (например, SQL-инъекцию, которая просто возвращает данные и не порождает необычных syscalls). Для них — WAF / RASP / код-ревью.

## Документация

- [Отчёт MVP (EN)](docs/mvp_report.md)
- [Отчёт MVP (RU)](docs/mvp_report_ru.md)
- [Проблема и решение — экспертам](docs/problem_solution_experts.md)
- [Проблема и решение — пользователям](docs/problem_solution_users.md)

## Лицензия

Apache 2.0 — см. [LICENSE](LICENSE).
