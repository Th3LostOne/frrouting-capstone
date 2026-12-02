# Multiple Robot Movement Results

- Completed attachments: 96/96.
- Correct observer mappings at batch checkpoints: 93/96.
- Correct observer mappings at the final checkpoint: 6/6.
- Type 2 origin event estimates: {'withdraw MAC/IP': 78, 'withdraw MAC-only': 93, 'advertise MAC-only': 93, 'advertise MAC/IP': 76}.
- Learning ARP errors: 26 (see the move log for each error).
- Matching Zebra duplicate detection log entries: 0.
- Duplicate flags observed at checkpoints: 0.
- Observed BGP session drops: 0 across 10/10 tracked peers.
- Batch 11 mismatches: host11 (expected 10.0.0.2, saw None).
- host11 also had a learning ARP error in batch 11.
- The spine captures show no originating Type 2 advertisement from leaf2 for host11 in batch 11.
- Batch 14 mismatches: host12 (expected 10.0.0.3, saw None).
- host12 also had a learning ARP error in batch 14.
- The spine captures show no originating Type 2 advertisement from leaf3 for host12 in batch 14.
- Batch 15 mismatches: host11 (expected 10.0.0.2, saw None).
- host11 also had a learning ARP error in batch 15.
- The spine captures show no originating Type 2 advertisement from leaf2 for host11 in batch 15.

Batch checkpoints verify selected locations after the configured dwell. Transient state between checkpoints may go unobserved. The origin estimate groups matching copies across spines within each batch. DAD freeze policy is recorded separately from observed duplicate state. Use the captures and router logs to investigate mismatches.
