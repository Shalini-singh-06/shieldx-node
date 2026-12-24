# Custom rule examples (INACTIVE)

The gateway does not load these rules in Phase 1. They illustrate the intended format only.
Place real, reviewed rules here in Phase 2 after detection-only validation.

```apache
# Example: flag suspicious traversal sequences in a query string.
# This is documentation, not an active control.
SecRule ARGS "@contains ../" \
    "id:100001,phase:2,pass,log,tag:'shieldx/custom',msg:'Path traversal probe'"
```

Rules must never be enabled without:

- a labelled test fixture;
- a false-positive review;
- an explicit detection-only rollout;
- documentation of the resulting action.
