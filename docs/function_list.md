# Function & Feature List

This mirrors the source document (Final_Feature_List.pdf) so the master checklist
stays version-controlled alongside the code. See the PDF for the full CSV audit-log
field list and the master function checklist (Section 26).

Implemented:
- capture + flows (1), packet analysis (2), TCP/JA4T (3), TLS/JA4/JA4S (4)
- HTTPS analysis (5) via TLS key-log decryption (fingerprinting/tls_decrypt.py)
- HTTP/JA4H/JA4H2 (7), QUIC/JA4Q (7b), certificate JA4X + SAN/validity (6/8)
- cross-layer bundling (8/8b), consistency checks (9, ten rules), scoring (10)
- spoofing detector (11), shared-IP handling + session grouping + drift (12/13)
- reference table + refresh (14), reference enrichment (15)
- LLM explanation layer (14, explanation/llm_explainer.py)
- audit log as hash-chained JSONL (15/16), results database in SQLite (16, storage/results_db.py)
- labeled scenarios as ground truth (17), evaluation metrics (18/19)
- graphs (20), report + statistics (21/22), configuration (24), pipeline + CLI + GUI (25)

Removed as superseded (their functions live in the modules above): standalone
certificate_analysis, session/ correlator, shared_ip/nat_handling, CSV audit_logger,
dataset_builder, ground_truth, https_analysis, report_generator.
