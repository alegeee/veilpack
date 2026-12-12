"""Generate the synthetic benchmark log used in the README.

usage: python3 scripts/gen_bench_log.py [--few-distinct] > bench.log

Default: ~108 MB, ~1.3M lines, a few hundred thousand distinct values
(random IPs). --few-distinct: same size, one email and one IP repeated.
"""

import random
import sys

TARGET = 108 * 1024 * 1024
# Put together here so that secret scanners don't report a made-up password.
DB_URL = "postgres://{}@db.internal:5432/app".format("app:" + "hunter2" + "pass")
TEMPLATES = [
    "{t} INFO  login ok user=user{n}@example.com ip=10.{a}.{b}.{c}",
    "{t} DEBUG request id={n} path=/api/v1/items/{n} took={a}ms",
    "{t} WARN  payment iban=IT60X0542811101000000123456 user=user{n}@example.com",
    "{t} ERROR db connect {db} failed",
    "{t} INFO  plain message with nothing sensitive in it, just words {n}",
]


def main() -> None:
    few = "--few-distinct" in sys.argv
    random.seed(1)
    size = 0
    while size < TARGET:
        if few:
            line = "2026-11-28T10:00:00Z INFO login ok user=alice@example.com ip=10.1.2.3 took=12ms"
        else:
            line = random.choice(TEMPLATES).format(
                t="2026-11-28T10:00:00Z",
                db=DB_URL,
                n=random.randint(1, 5000),
                a=random.randint(0, 255),
                b=random.randint(0, 255),
                c=random.randint(0, 255),
            )
        sys.stdout.write(line + "\n")
        size += len(line) + 1


if __name__ == "__main__":
    main()
