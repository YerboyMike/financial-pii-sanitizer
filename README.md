# Financial PII Sanitizer

A lightweight, transparent, and battle-tested Python library for removing or masking Personally Identifiable Information (PII) from bank statements, CSV exports, and financial PDFs.

Used in production by [PnP Tax](https://pnp.tax) to protect user privacy.

## Installation

```bash
pip install financial-pii-sanitizer
```

Or install from source:

```bash
git clone https://github.com/YerboyMike/financial-pii-sanitizer.git
cd financial-pii-sanitizer
pip install .
```

Requires Python 3.9+. Zero dependencies.

## Quick Start

```python
from pii_sanitizer import sanitize_description, sanitize_text, mask_personal_name

# Mask a personal payee name
mask_personal_name("John Smith")  # → "J**n S**h"

# Sanitize a transaction description
sanitize_description("ZELLE PAYMENT TO John Smith")
# → "ZELLE PAYMENT TO J**n S**h"

# Sanitize full document text (strips account numbers, SSN, addresses)
sanitize_text("Account Holder: John Smith\nAccount: 1234567890\nSSN: 123-45-6789")
# → "Account Holder: [REDACTED]\nAccount: ****7890\nSSN: ***-**-****"
```

## How Upload & PII Sanitization Works

```mermaid
flowchart TD
    A[1. You upload<br>bank statement PDF/CSV] 
    --> B[2. File loaded into memory only]
    --> C[3. Instant PII Sanitization]
    
    C --> D[Strip: Name, Full Account #, Address, SSN, Routing]
    C --> E[Mask: Zelle/Venmo/Check payees<br>John Smith → J**n S**h]
    
    D & E --> F[4. Only cleaned/sanitized data continues]
    
    F --> G[5. Processing & Categorization<br>Claude AI + Smart Labeler]
    G --> H[6. Generate final Excel]
    H --> I[7. You download sanitized Excel]
    I --> J[Temp files automatically deleted]
```

### Step by Step

When a user uploads a bank statement to a service using this sanitizer:

1. **The file is read into memory** — never written to disk
2. **The sanitizer scans the text** using regex patterns (no AI, no network calls)
3. **High-risk PII is stripped immediately:**
   - Account numbers → redacted to last 4 digits (`****7890`)
   - Social Security Numbers → `***-**-****`
   - Addresses → `[ADDRESS REDACTED]`
   - Account holder names → replaced with generic label
4. **Personal payee names are partially masked** (optional):
   - `ZELLE PAYMENT TO John Smith` → `ZELLE PAYMENT TO J**n S**h`
   - `ACH DEBIT IND NAME: MICHAEL DOE` → `ACH DEBIT IND NAME: M**l D**`
   - Business names are **never** masked (Walmart, Amazon, Acme LLC stay as-is)
5. **The sanitized data flows through the rest of the pipeline** — any AI classification, Excel output, or API calls only ever see the cleaned version

The original raw data is never stored, logged, or transmitted.

## What We Strip (Always)

| PII Type | Before | After |
|----------|--------|-------|
| Account number | `Account: 1234567890` | `Account: ****7890` |
| SSN | `SSN: 123-45-6789` | `SSN: ***-**-****` |
| Address | `123 Main Street Anytown 12345` | `[ADDRESS REDACTED]` |
| Account holder name | `Account Holder: John Smith` | `Account Holder: [REDACTED]` |

## What We Mask (Optional)

Personal payee names are partially masked — enough to categorize the transaction, not enough to identify the person:

| Before | After | Why |
|--------|-------|-----|
| `ZELLE PAYMENT TO John Smith` | `ZELLE PAYMENT TO J**n S**h` | Personal transfer |
| `VENMO TO Sarah Jones` | `VENMO TO S**h J**s` | Personal transfer |
| `CHECK PAID TO Mike Johnson` | `CHECK PAID TO M**e J**n` | Personal check |
| `ACH IND NAME: ROBERT DOE` | `ACH IND NAME: R**t D**` | Personal ACH |
| `CASHAPP TO Alex Lee` | `CASHAPP TO A**x L**` | Personal transfer |
| `WIRE TO Bob` | `WIRE TO B**` | 3-letter name |

## What We Never Touch

These are needed for tax processing and are not PII:

- **Merchant names** — Walmart, Amazon, Starbucks, Home Depot
- **Business names** — anything with LLC, Inc, Corp, Co, Ltd
- **Transaction amounts** — $45.99, -$1,200.00
- **Dates** — 01/15/2025
- **Check numbers** — #1047
- **Transaction types** — deposit, withdrawal, fee, payment

## How It Works

The sanitizer uses **pure regex pattern matching**. No AI, no machine learning, no external API calls.

1. **Account info patterns**: regex for 8-17 digit sequences, SSN format (XXX-XX-XXXX), street address patterns
2. **Personal name detection**: looks for known prefixes (`ZELLE TO`, `VENMO TO`, `IND NAME:`, `CHECK PAID TO`, etc.) followed by text that doesn't look like a business
3. **Business detection**: checks for suffixes (LLC, Inc, Corp) and known merchant names
4. **Partial masking**: keeps first and last letter of each word, replaces middle with `**`

```
mask_personal_name("John") → "J**n"      (4 letters: keep first + last)
mask_personal_name("Bob")  → "B**"       (3 letters: keep first only)
mask_personal_name("Jo")   → "Jo"        (2 letters: too short to mask)
```

## Security Model

- **No network calls** — the sanitizer runs entirely in-process, never contacts any external service
- **No data persistence** — nothing is written to disk, database, or cache
- **No AI/ML** — pure deterministic regex, same input always produces same output
- **Thread-safe** — can run concurrently on multiple requests
- **Zero dependencies** — only Python standard library (`re`, `logging`, `threading`)
- **Fails safe** — if a pattern doesn't match, the data passes through unchanged (we don't corrupt valid data)

## Limitations

This is a practical, production-grade sanitizer — not a perfect one. Be aware of:

- **Regex-based** — may miss unusual name formats or non-English names
- **Not a full NER/AI solution** — doesn't use named entity recognition; relies on known prefixes
- **Business detection is heuristic** — a sole proprietorship named "John Smith Consulting" (without LLC/Inc) might get masked
- **Address detection is US-focused** — patterns match US street formats and zip codes
- **Users should still review output** — this is a safety net, not a guarantee

For maximum privacy, we recommend keeping both sanitization toggles ON (the default).

## Running Tests

```bash
pytest test_pii_sanitizer.py -v
```

41 tests covering:
- Personal name masking (various lengths, edge cases)
- Business vs personal detection (LLC, Inc, known merchants)
- Transaction description sanitization (Zelle, Venmo, ACH, checks)
- Full text sanitization (account numbers, SSN, addresses)
- Filename sanitization (account numbers, preserving years)
- PII detection reporting

## Why This Is Open Source

We believe privacy code should be verifiable. If we claim to protect your data, you should be able to read the exact code that does it.

This library is used in production at [pnp.tax](https://pnp.tax) — an AI-powered bank statement processor for accountants. Every file uploaded to our platform passes through this sanitizer before any processing begins.

We open-sourced it because:
- **Trust** — you can verify exactly what we strip and what we keep
- **Transparency** — auditors and security reviewers can inspect without NDA
- **Contribution** — if you find a gap, you can report it or submit a fix

## License

MIT — use it however you want. See [LICENSE](LICENSE).
