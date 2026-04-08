"""
PII Sanitizer for Bank Statement Processing.

Strips/masks personally identifiable information from bank statement
text before it flows through the processing pipeline (Claude API,
Excel output, logs).

Two levels:
  1. Account info (always recommended): strips account numbers, SSN,
     addresses, routing numbers, account holder names
  2. Payee masking (optional): masks personal names in Zelle, Venmo,
     ACH, and check descriptions while keeping merchant names intact

Usage:
    from src.services.pii_sanitizer import sanitize_text, sanitize_description

    clean_text = sanitize_text(raw_pdf_text, mask_payees=True)
    clean_desc = sanitize_description("ZELLE TO John Smith", mask_payees=True)
"""

import re
import logging
from typing import List, Dict, Optional

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Thread-local config — set once per request, read anywhere in pipeline
# ---------------------------------------------------------------------------



def configure(sanitize_account: bool = True, mask_payees: bool = True):
    """Set PII sanitization config for the current request thread."""
    _config.sanitize_account = sanitize_account
    _config.mask_payees = mask_payees


def is_enabled() -> bool:
    """Check if account info sanitization is active for this request."""
    return getattr(_config, 'sanitize_account', True)


def should_mask_payees() -> bool:
    """Check if personal payee masking is active for this request."""
    return getattr(_config, 'mask_payees', True)


PII_CLAUDE_NOTICE = (
    'Note: For privacy, personal payee names in this data have been partially '
    'masked (e.g. "J**n S**h" instead of full names). Treat masked payee names '
    'as personal transfers/gifts unless context indicates otherwise. Business '
    'and merchant names are never masked. Do not attempt to reconstruct or '
    'guess real names.\n\n'
)


def get_claude_pii_notice() -> str:
    """Return PII notice for Claude prompts, or empty string if disabled."""
    if is_enabled() and should_mask_payees():
        return PII_CLAUDE_NOTICE
    return ""

# ---------------------------------------------------------------------------
# Business name indicators (never mask these)
# ---------------------------------------------------------------------------
BUSINESS_SUFFIXES = {
    "llc", "inc", "corp", "co", "ltd", "lp", "plc", "pllc",
    "associates", "partners", "group", "holdings", "services",
    "solutions", "enterprises", "foundation", "company",
}

# Common merchants/services (never mask)
# KNOWN_MERCHANTS: Configurable set of merchant names that should never be masked.
# Add your own merchants here.
KNOWN_MERCHANTS = set()

# ---------------------------------------------------------------------------
# Personal transfer prefixes (always mask the name after these)
# ---------------------------------------------------------------------------
PERSONAL_PREFIXES = [
    r"ZELLE\s+(TO|FROM|PAYMENT\s+TO|PAYMENT\s+FROM)\s+",
    r"VENMO\s+(TO|FROM|PAYMENT\s+TO|CASHOUT)\s+",
    r"CASHAPP\s+(TO|FROM)\s+",
    r"IND\s+NAME:\s*",
    r"CHECK\s+PAID\s+TO\s+",
    r"PAYMENT\s+TO\s+",
    r"TRANSFER\s+TO\s+",
    r"ACH\s+DEBIT\s+TO\s+",
    r"ACH\s+CREDIT\s+FROM\s+",
    r"WIRE\s+TO\s+",
    r"WIRE\s+FROM\s+",
]

# Compiled patterns
_PERSONAL_RE = [re.compile(p, re.IGNORECASE) for p in PERSONAL_PREFIXES]

# Account info patterns
_ACCOUNT_NUM_RE = re.compile(r'\b\d{8,17}\b')  # 8-17 digit sequences
_SSN_RE = re.compile(r'\b\d{3}-\d{2}-\d{4}\b')
_ROUTING_RE = re.compile(r'\b\d{9}\b')  # 9-digit routing numbers
_ACCT_LABEL_RE = re.compile(
    r'(account\s*(number|#|no\.?)?:?\s*)\d+',
    re.IGNORECASE,
)
_NAME_HEADER_RE = re.compile(
    r'^(account\s+holder|name|customer|member)\s*:?\s*(.+)$',
    re.IGNORECASE | re.MULTILINE,
)
_ADDRESS_RE = re.compile(
    r'\d+\s+\w+\s+(st|street|ave|avenue|blvd|boulevard|rd|road|dr|drive|ln|lane|ct|court|way|pl|place)\b.*?\d{5}(-\d{4})?',
    re.IGNORECASE,
)


# ---------------------------------------------------------------------------
# Core masking function
# ---------------------------------------------------------------------------

def mask_personal_name(name: str) -> str:
    """
    Mask a personal name while keeping shape for categorization.

    "John Smith" → "J**n S**h"
    "Sarah" → "S**h"
    "Jo" → "Jo"
    """
    if not name or not name.strip():
        return name

    words = name.strip().split()
    masked = []
    for word in words:
        # Skip common non-name words
        if word.lower() in ("to", "from", "the", "and", "of", "for", "a"):
            masked.append(word)
            continue

        clean = re.sub(r'[^a-zA-Z]', '', word)
        if len(clean) <= 2:
            masked.append(word)
        elif len(clean) == 3:
            masked.append(clean[0] + "**")
        else:
            masked.append(clean[0] + "**" + clean[-1])

    return " ".join(masked)


def _is_likely_business(name: str) -> bool:
    """Check if a name looks like a business rather than a person."""
    name_lower = name.lower().strip()

    # Check for business suffixes
    words = name_lower.split()
    for w in words:
        w_clean = re.sub(r'[^a-z]', '', w)
        if w_clean in BUSINESS_SUFFIXES:
            return True

    # Check known merchants
    for merchant in KNOWN_MERCHANTS:
        if merchant in name_lower:
            return True

    # Names with numbers are usually businesses (Store #1234)
    if re.search(r'#\d+|\d{3,}', name):
        return True

    return False


# ---------------------------------------------------------------------------
# Description sanitization
# ---------------------------------------------------------------------------

def sanitize_description(desc: str, mask_payees: bool = True) -> str:
    """
    Sanitize a single transaction description.

    Masks personal payee names (Zelle, Venmo, ACH, checks) while
    keeping merchant/business names intact.

    Args:
        desc: Raw transaction description.
        mask_payees: If True, mask personal names. If False, only strip account numbers.

    Returns:
        Sanitized description string.
    """
    if not desc or not isinstance(desc, str):
        return desc or ""

    result = desc

    # Always strip embedded account numbers
    result = _SSN_RE.sub("***-**-****", result)
    result = _ACCT_LABEL_RE.sub(lambda m: m.group(1) + "****", result)

    if not mask_payees:
        return result

    # Check each personal prefix pattern
    for pattern in _PERSONAL_RE:
        match = pattern.search(result)
        if match:
            prefix_end = match.end()
            name_part = result[prefix_end:].strip()

            # Don't mask if it looks like a business
            if name_part and not _is_likely_business(name_part):
                masked_name = mask_personal_name(name_part)
                result = result[:prefix_end] + masked_name
            break  # only process the first matching prefix

    return result


# ---------------------------------------------------------------------------
# Full text sanitization (for PDF text sent to Claude)
# ---------------------------------------------------------------------------

def sanitize_text(text: str, mask_payees: bool = True,
                  client_name: str = "") -> str:
    """
    Strip PII from full document text (PDF extractions).

    Removes account numbers, SSNs, addresses, routing numbers,
    and account holder names. Optionally masks personal payee names.

    Args:
        text: Raw extracted text from a bank statement.
        mask_payees: If True, also mask personal payee names in descriptions.
        client_name: Optional replacement for detected account holder name.

    Returns:
        Sanitized text string.
    """
    if not text:
        return text or ""

    result = text

    # Strip SSNs
    result = _SSN_RE.sub("***-**-****", result)

    # Strip/redact account numbers (keep last 4)
    def _redact_acct(m):
        num = m.group()
        if len(num) >= 8:
            return "****" + num[-4:]
        return num
    result = _ACCOUNT_NUM_RE.sub(_redact_acct, result)

    # Strip addresses
    result = _ADDRESS_RE.sub("[ADDRESS REDACTED]", result)

    # Strip account holder name lines
    def _replace_name(m):
        label = m.group(1)
        replacement = client_name if client_name else "[REDACTED]"
        return f"{label}: {replacement}"
    result = _NAME_HEADER_RE.sub(_replace_name, result)

    # If masking payees, process each line for personal transfer patterns
    if mask_payees:
        lines = result.split('\n')
        sanitized_lines = []
        for line in lines:
            sanitized_lines.append(sanitize_description(line, mask_payees=True))
        result = '\n'.join(sanitized_lines)

    return result


# ---------------------------------------------------------------------------
# Filename sanitization
# ---------------------------------------------------------------------------

def sanitize_filename(filename: str) -> str:
    """
    Strip account numbers from filenames.

    "Chase7721_Activity20250101.CSV" → "Chase****_Activity20250101.CSV"
    """
    if not filename:
        return filename

    # Replace 4-6 digit account numbers in filenames, but not years (2020-2029)
    def _redact_fn(m):
        num = m.group(2)
        # Don't redact years
        if len(num) == 4 and num.startswith("20"):
            return m.group(0)
        return m.group(1) + "****" + m.group(3)
    return re.sub(r'(\D)(\d{4,6})(\D|$)', _redact_fn, filename)


# ---------------------------------------------------------------------------
# PII detection report (optional — for user transparency)
# ---------------------------------------------------------------------------

def detect_pii(text: str) -> List[Dict]:
    """
    Detect PII patterns in text without removing them.
    Returns a list of findings for user reporting.
    """
    findings = []

    for m in _SSN_RE.finditer(text):
        findings.append({"type": "SSN", "location": m.start(), "masked": "***-**-****"})

    for m in _ACCOUNT_NUM_RE.finditer(text):
        if len(m.group()) >= 8:
            findings.append({"type": "Account Number", "location": m.start(), "masked": "****" + m.group()[-4:]})

    for m in _ADDRESS_RE.finditer(text):
        findings.append({"type": "Address", "location": m.start(), "masked": "[REDACTED]"})

    for m in _NAME_HEADER_RE.finditer(text):
        findings.append({"type": "Account Holder Name", "location": m.start(), "masked": "[REDACTED]"})

    for pattern in _PERSONAL_RE:
        for m in pattern.finditer(text):
            name_after = text[m.end():m.end() + 40].strip().split('\n')[0]
            if name_after and not _is_likely_business(name_after):
                findings.append({
                    "type": "Personal Payee Name",
                    "location": m.start(),
                    "original": name_after[:30],
                    "masked": mask_personal_name(name_after[:30]),
                })

    return findings
