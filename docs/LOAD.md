# Measured limits

Measured on 2026-12-25 with `scripts/load_test.py --write` on one computer (8 cores, 16 GB memory, Windows). The load came from the same computer, so a server can do more.
One API process was used.

## Interface

5,000 runs, 20,000 results and 2,000 findings are stored.

| Page data | People at once | Answers a second | Median | 95% within | Errors |
|---|---|---|---|---|---|
| Command center | 1 | 15 | 63 ms | 110 ms | 0 |
| Command center | 20 | 34 | 578 ms | 787 ms | 0 |
| Runs | 1 | 61 | 16 ms | 31 ms | 0 |
| Runs | 20 | 111 | 78 ms | 618 ms | 0 |
| Findings | 1 | 48 | 16 ms | 32 ms | 0 |
| Findings | 20 | 78 | 250 ms | 355 ms | 0 |
| Counts of findings | 1 | 61 | 16 ms | 31 ms | 0 |
| Counts of findings | 20 | 127 | 63 ms | 548 ms | 0 |

Memory of the API afterwards: 134 MB.

## Model gateway

The fake model needs 50 ms for each answer, and at most 8 calls run at once. Callers that are turned away try again after 50 ms.

| Situation | Callers | Answers a second | Median | 95% within | Refused | Most at the model at once |
|---|---|---|---|---|---|---|
| Normal | 1 | 14 | 78 ms | 98 ms | 0 | 1 |
| Normal | 8 | 93 | 78 ms | 110 ms | 0 | 8 |
| Normal | 60 | 104 | 546 ms | 688 ms | 0 | 8 |
| Slow model (1 s), more callers than the 8 places and 64 in line | 200 | 7 | 8383 ms | 13635 ms | 266 | 8 |
| 1 of 10 answers fails for a moment | 8 | 62 | 78 ms | 492 ms | 0 | 8 |

When the model server fails completely, 50 requests led to only 5 calls, because the gateway stops asking after 5 failures in a row.
Memory of the gateway afterwards: 105 MB.
Every one of the 1615 calls was written down, with up to 3 tries.

## Queue

4 workers took 400 waiting jobs in 7.9 s, starting the workers included. Taken twice: 0.
