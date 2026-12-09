# Unicom Asia Preferred IPs

Automatically updated preferred-IP list for China Unicom / Asia-region use.

Subscription source (fill into CFNext custom-subscription aggregation):

```
https://raw.githubusercontent.com/dagai16/unicom-asia-preferred/main/data/unicom-asia.txt
```

Every 30 minutes GitHub Actions aggregates six public preferred-IP sources
(MJZ, Mia, LZ, vvHan, WeTest, CFYes), keeps Asia-labelled and
Unicom-labelled entries, deduplicates, removes promotional IPs, and
TCP-liveness-checks each endpoint before writing `data/unicom-asia.txt`.

Note: the Actions runner is not on China Unicom, so the check only filters
dead endpoints. Rank latency on your own network (e.g. v2rayNG real-connection
test with auto-delete and auto-sort).
