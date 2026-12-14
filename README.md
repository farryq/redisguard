# redisguard

Zero-dependency local **Redis Config (`redis.conf`) & Client Security Auditor** — catches `protected-mode no`, `bind 0.0.0.0`, missing `requirepass`/ACL, blocking `KEYS *`, `FLUSHALL`/`FLUSHDB`, and unencrypted `redis://` URLs with SARIF 2.1.0, Baseline PR Diffing, `--staged`, and `action.yml`.

```bash
npx @farryq/redisguard --demo
npx @farryq/redisguard . --sarif --output redisguard.sarif
```

## License
MIT
