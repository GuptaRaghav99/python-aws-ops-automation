# AWS Auto-Remediation Engine (Python 3.11+)

Automation that fixes production incidents — and, more importantly, knows when to
refuse.

Deciding *what* to do about a saturated connection pool is the easy half. The hard
half is not doing it: not acting twice on one alarm, not restart-looping a service,
not draining a third of the fleet because a rule had a typo in it, and not hammering
an API that is already failing. That refusal logic is what this project is about.

```
$ ./run.sh apply

signals: 6   playbooks: 5   decisions: 6
----------------------------------------------------------------------------------------------------
EXECUTED   payments-pool-exhaustion   payments-api-asg      remediation applied
           └─ applied scale_out(asg=payments-api-asg, by=2, max_capacity=20)
SUPPRESSED payments-pool-exhaustion   payments-api-asg      cooling down: acted 0s ago, cooldown is 900s
EXECUTED   gateway-5xx-restart        gateway               remediation applied
           └─ applied restart_service(cluster=prod, service=gateway)
SUPPRESSED worker-disk-pressure       i-0a1b2c3d4e5f60718   blast radius: would affect 1/3 (33%) of the fleet, limit is 20%
SUPPRESSED credentials-expiring       prod/db/app           playbook requires human approval
EXECUTED   queue-backlog-watch        settlement-dlq        notify-only playbook
----------------------------------------------------------------------------------------------------
executed=3  dry_run=0  suppressed=3  failed=0
```

Every line above is a different guard doing its job.

## Running it

**No dependencies.** The engine, the guards, the playbook loader and all 42 tests are
pure standard library — `boto3` is needed only to talk to real AWS.

```bash
./run.sh test     # 42 tests, ~5ms
./run.sh demo     # replay sample signals (dry run)
./run.sh apply    # same, with remediation "executed" against the in-memory target
```

Against real AWS:

```bash
pip install -e '.[aws]'
python -m awsops --playbooks playbooks/production.toml --table remediation-state \
                 --topic arn:aws:sns:us-east-1:123456789012:remediation --apply
sam deploy -t infra/template.yaml --guided     # Lambda + DynamoDB + SNS + alarms
```

## Architecture

```
CloudWatch alarms ──┐
EventBridge event ──┴─► Signal ─► match playbooks ─► GUARDS ─► circuit ─► retry ─► AWS API
                                                       │                             │
                                                       └────────► audit ◄────────────┘
                                                          (DynamoDB, every decision)
```

The design constraint that shapes everything: **nothing outside `awsops/aws/` imports
boto3.** The engine talks to `Protocol`s defined in [`ports.py`](awsops/ports.py), and
the in-memory adapters in [`memory.py`](awsops/memory.py) implement the same contract.
That is why the safety logic has 42 tests that run offline in milliseconds instead of
three tests that need an AWS account — and untested safety logic is not safety logic.

## The guards

Run in order; the first refusal wins. Cheap local checks first, side-effecting last.

| Guard | Stops | Why it exists |
|---|---|---|
| `ApprovalGuard` | Destructive actions running unattended | Credential rotation and queue purges are hard to undo. They page with a proposed action attached instead. |
| `BlastRadiusGuard` | Taking out more of the fleet than the outage would | Draining 1 of 3 workers is 33% of capacity. An unknown fleet size is treated as unconstrained, not blocked — failing closed would disable remediation exactly when a describe call is failing. |
| `CooldownGuard` | Restart loops | Remediation takes time to show in metrics. Without a cooldown the alarm is still firing next poll, the automation acts again, and the loop is indistinguishable from the outage. |
| `RateLimitGuard` | A bad rule sweeping the estate | Per-playbook, not per-target: the failure mode is one wrong rule firing everywhere. |
| `IdempotencyGuard` | Acting twice on one alarm | An atomic claim, not a read-then-write check. Runs **last** of the read-only guards because winning the claim consumes it — running it earlier would burn the claim on a decision a later guard was going to refuse, and the real remediation would then be suppressed as a duplicate. |

## Details worth a look

**[`aws/dynamodb.py`](awsops/aws/dynamodb.py) — the `ConditionExpression` in `claim()`.**
Two invocations can process the same alarm concurrently: the scheduled sweep and the
EventBridge trigger, or simply a retried invocation. A read-then-write "have we handled
this?" has a window in which both decide they are first, and the service gets restarted
twice. A conditional write closes that window in the database, which is the only place
it can be closed. The condition also accepts an *expired* claim, because DynamoDB TTL
deletion lags by up to 48 hours and a claim nobody can reclaim is a permanent outage of
that remediation.

**[`retry.py`](awsops/retry.py) — full jitter, and a retryable-error allowlist.**
Every Lambda in a fleet reacts to the same throttle at the same instant; deterministic
backoff resynchronises them into a thundering herd on each retry round. And
`ThrottlingException` is worth retrying while `AccessDenied` is not — retrying an IAM
failure turns a fast, clear error into a slow, confusing one.

**[`circuit.py`](awsops/circuit.py) — one breaker per playbook.** Retries handle a flaky
call; they make a comprehensively broken target *worse*. A failed half-open probe
re-opens immediately rather than waiting for the threshold again — one probe is all the
evidence needed.

**[`engine.py`](awsops/engine.py) — dry run is the default, and it runs the guards.**
Opting into mutating production is a deliberate act. And a dry run that skipped the
guards would report actions a live run would refuse, which is worse than no dry run at
all.

**Failed actions don't arm the cooldown.** Charging a failure against the cooldown
would lock out the retry that might have worked.

## Playbooks

TOML via stdlib `tomllib` — no dependency, and no significant indentation to get wrong
at 03:00. Unknown keys are a hard error: a typo'd `cooldown_second` that silently
reverts to a default is exactly the bug you find out about during the next incident.

```toml
[[playbook]]
name = "payments-pool-exhaustion"
  [playbook.match]
  metric = "DatabaseConnectionsPct"
  service = "payments-api"
  comparison = ">="
  threshold = 90.0
  min_severity = "high"

  [playbook.action]
  kind = "scale_out"
  params = { asg = "payments-api-asg", by = 2, max_capacity = 20, impacts = 2 }

  [playbook.guards]
  cooldown_seconds = 900
  max_actions_per_hour = 3
  max_fleet_fraction = 0.34
```

Action kinds are a closed enum (`restart_service`, `scale_out`, `drain_instance`,
`purge_queue`, `rotate_credentials`, `notify_only`). Auto-remediation that can run
arbitrary commands is a remote-code-execution feature with a friendly name.

## Infrastructure

[`infra/template.yaml`](infra/template.yaml) is a SAM template — Lambda, DynamoDB with
TTL, SNS, DLQ, and an alarm on the remediation function itself, because nothing else is
watching the watcher. Two things in it are deliberate:

- `ReservedConcurrentExecutions: 1` — the conditional write already prevents
  double-remediation, but serialising invocations keeps the audit log readable.
  Remediation is not a throughput problem.
- Mutating IAM actions are scoped by `aws:ResourceTag/AutoRemediate: enabled`. Without
  that condition, one bad playbook reaches every resource in the account.

## Tests

```
Ran 42 tests in 0.005s — OK
```

A `FakeClock` makes cooldowns, rate limits and backoff assertable in milliseconds.
Tests that sleep for real get deleted the first time CI is slow.

Each test names a production failure mode: acting twice on one alarm, restart-looping,
a rule sweeping the fleet, retrying an IAM error, hammering a dead API, a failed action
locking out its own retry, a dry run diverging from a live run, and a destructive
playbook slipping past approval.

```
tests/test_retry_and_circuit.py    backoff, jitter distribution, error classification,
                                   breaker state machine
tests/test_guards_and_engine.py    every guard, execution path and audit invariant
tests/test_playbooks.py            strict config validation + the shipped playbooks
```

That last file asserts the *shipped* `production.toml` gates destructive actions — the
test that fails if someone helpfully automates credential rotation.

## Layout

```
awsops/
  models.py      Signal, Action, Decision, Record (frozen — audit rows aren't editable)
  clock.py       Clock protocol, SystemClock, FakeClock
  retry.py       full-jitter backoff + retryable-error classification
  circuit.py     three-state circuit breaker
  ports.py       the AWS boundary, as Protocols
  playbook.py    strict TOML loader
  guards.py      the safety layer
  engine.py      match → guard → break → retry → execute → audit
  memory.py      in-memory adapters (tests and --local)
  cli.py         python -m awsops
  lambda_handler.py
  aws/           the only package that imports boto3
infra/template.yaml
playbooks/production.toml
```
