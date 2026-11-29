# Architecture review examples

Each example starts with an observed relationship and asks which obligation or change makes it important. Run the commands from the repository root with `deslop` on your `PATH`. [Review guide](review.md)

## Cycles between architecture groups

![A cycle between UI and domain groups becomes a one-way dependency after Spec moves to domain/contracts](diagrams/layer-cycle.svg)

In the runnable example, `ui/entry` calls `domain/model.Encode`, whose parameter type is defined in `ui/contracts`. The Go imports form an acyclic chain. When projected onto the configured `ui` and `domain` groups, the same imports form a cycle. [Before source](examples/layer-cycle/before) · [Group configuration](examples/layer-cycle/deslop.json)

Identify which side determines the meaning of `Spec`. If `Spec` describes the UI format, the UI can translate it into an input owned by the domain when calling `Encode`. In this example, `Spec` defines the input to the domain operation, so the revised code places it in `domain/contracts`. Both `Display` and `Encode` now refer to the domain contract. [After source](examples/layer-cycle/after)

To check that the finding is resolved, compare the two versions with the same configuration.

```sh
baseline=$(mktemp)
deslop baseline create --root docs/examples/layer-cycle/before \
  --config docs/examples/layer-cycle/deslop.json --rules=layer-cycle --output "$baseline"
deslop baseline check --root docs/examples/layer-cycle/after \
  --config docs/examples/layer-cycle/deslop.json --rules=layer-cycle \
  --baseline "$baseline" --format=json
```

The comparison records one resolved finding in `baselineSummary.resolved`. [Baselines and suppressions](usage.md#baseline-and-suppressions)

## tangle

![A dependency cycle between three types becomes a sequence coordinated by ApplyIncrement](diagrams/tangle.svg)

`Counter` calls `Journal` and `Notifier`, `Journal` calls `Notifier`, and `Notifier` reads `Counter`. `ApplyIncrement` can coordinate these steps and pass the new count explicitly, removing the cycle between the three types. [Before source](examples/tangle/before) · [After source](examples/tangle/after) · [Rule reference](rules.md#tangle)

```sh
deslop scan --root docs/examples/tangle/before --rules=tangle --fail-on=none
deslop scan --root docs/examples/tangle/after --rules=tangle --fail-on=none
```

## field-leak

![A direct write to Queue.Head becomes a call to Queue.Pop](diagrams/field-leak.svg)

`worker.Discard` advances a queue by writing `Queue.Head`. Calling `Queue.Pop` lets the queue check bounds and update its position together. The queue can then keep its position private. [Before source](examples/field-leak/before) · [After source](examples/field-leak/after) · [Rule reference](rules.md#field-leak)

```sh
deslop scan --root docs/examples/field-leak/before --rules=field-leak --fail-on=none
deslop scan --root docs/examples/field-leak/after --rules=field-leak --fail-on=none
```

The first scan includes this finding.

```text
worker/worker.go:8:4: info[field-leak]: An external owner writes storage used by the declaring type's representation.
  example.com/shop/queue#type:Queue.Head · 1 access(es) from 1 owner(s)
  ├─ example.com/shop/worker#func:Discard · 1 access(es)
```

## shallow-module

![Eight pricing method calls become a single Cart.Quote call](diagrams/shallow-module.svg)

`handler.Preview` originally sequences eight methods on `pricing.Cart` to calculate one quote. `Cart.Quote` gives the handler one operation and keeps ordering and error handling in `pricing`. [Before source](examples/shallow-module/before) · [After source](examples/shallow-module/after) · [Upstream configuration](examples/shallow-module/upstream.json)

```sh
for stage in before after; do
  root="docs/examples/shallow-module/$stage"
  deslop scan --root "$root" --rules=shallow-module --fail-on=none --format=json
  deslop scan --root "$root" --config docs/examples/shallow-module/upstream.json \
    --rules=shallow-module --fail-on=none
done
```

In the default profile, `values.A` on the `type-depth` inventory entry for `Cart` drops from eight to one. The opt-in `upstream` profile reports a candidate only for the original interface. [Rule reference](rules.md#shallow-module)

## Shared format and defaults

Consider two callers that pass the same version number to an encoder. If they write the same format, a format change may require edits in both callers. Compare a shared constant with a format-specific operation. The constant centralizes the number. The operation can also centralize the choice of format. If the callers serve independently versioned protocols, keep the format choice with each caller.

Consider two call sites that set the same buffer size. The repeated value is observable. Whether it belongs in a default depends on who owns the setting and whether performance or memory requirements differ. Check callers with other settings before changing the public operation.

## Shared state and call order

Suppose two methods update fields that must change together. Inspect the normal call sequence, the shared invariant, and failures between calls. A single operation can own the complete transition. If the stages are used independently, compare keeping them separate with explicit preconditions and tests for each transition.

## Naming and documentation

Suppose `Count` accepts a nil slice and duplicate values, and leaves the input unchanged. Put those guarantees in the exported comment. A short name such as `n` can be clear in a small loop. Keep a note about the deduplication helper beside the implementation when callers can understand the contract without it.

## Error contracts and useful wrappers

Suppose `Remove` ensures an item is absent. It treats `fs.ErrNotExist` as success and preserves permission failures and cancellation. A stricter operation can return the missing-item error for callers that need to distinguish that case. Compare the contracts against the recovery behavior the caller needs.

A `RemoveWithAudit` wrapper can pass the operation's result to an audit callback and return the error unchanged. When auditing is required at this boundary, the wrapper gives callers one operation and keeps the audit obligation in one place. A wrapper that only forwards arguments and returns the result needs a separate reason to exist, such as API compatibility.
