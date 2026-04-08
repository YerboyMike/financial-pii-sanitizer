"""
Tests for PII Sanitizer
========================

Run: pytest tests/test_pii_sanitizer.py -v
"""

import pytest
from pii_sanitizer import (
    mask_personal_name,
    sanitize_description,
    sanitize_text,
    sanitize_filename,
    detect_pii,
    _is_likely_business,
)


# ============================================================
# MASK PERSONAL NAME
# ============================================================

class TestMaskPersonalName:

    def test_two_word_name(self):
        assert mask_personal_name("John Smith") == "J**n S**h"

    def test_three_word_name(self):
        assert mask_personal_name("Mary Jane Watson") == "M**y J**e W**n"

    def test_short_name(self):
        assert mask_personal_name("Jo") == "Jo"

    def test_three_letter_name(self):
        assert mask_personal_name("Bob") == "B**"

    def test_single_name(self):
        assert mask_personal_name("Alexander") == "A**r"

    def test_empty(self):
        assert mask_personal_name("") == ""

    def test_none(self):
        assert mask_personal_name(None) is None

    def test_preserves_prepositions(self):
        result = mask_personal_name("to John")
        assert result.startswith("to ")


# ============================================================
# IS LIKELY BUSINESS
# ============================================================

class TestIsLikelyBusiness:

    def test_llc(self):
        assert _is_likely_business("Acme LLC") is True

    def test_inc(self):
        assert _is_likely_business("Widget Inc") is True

    def test_corp(self):
        assert _is_likely_business("Big Corp") is True

    def test_known_merchant(self):
        # KNOWN_MERCHANTS is empty in open-source version — test with store number instead
        assert _is_likely_business("AMAZON STORE #1234") is True

    def test_store_number(self):
        assert _is_likely_business("TARGET STORE #1234") is True

    def test_personal_name(self):
        assert _is_likely_business("John Smith") is False

    def test_personal_name_simple(self):
        assert _is_likely_business("Sarah Jones") is False


# ============================================================
# SANITIZE DESCRIPTION
# ============================================================

class TestSanitizeDescription:

    def test_zelle_personal(self):
        result = sanitize_description("ZELLE PAYMENT TO John Smith")
        assert "John" not in result
        assert "Smith" not in result
        assert "ZELLE PAYMENT TO" in result
        assert "J**n S**h" in result

    def test_venmo_personal(self):
        result = sanitize_description("VENMO TO Sarah Jones")
        assert "Sarah" not in result
        assert "VENMO TO" in result

    def test_ach_ind_name(self):
        result = sanitize_description("ACH DEBIT IND NAME: MICHAEL DOE")
        assert "MICHAEL" not in result
        assert "DOE" not in result

    def test_check_paid_to_personal(self):
        result = sanitize_description("CHECK PAID TO Robert Brown")
        assert "Robert" not in result
        assert "CHECK PAID TO" in result

    def test_business_not_masked(self):
        result = sanitize_description("ZELLE PAYMENT TO Acme LLC")
        assert "Acme LLC" in result  # business, not masked

    def test_merchant_preserved(self):
        result = sanitize_description("AMAZON PURCHASE #12345")
        assert "AMAZON" in result

    def test_regular_transaction_unchanged(self):
        result = sanitize_description("STARBUCKS STORE #456")
        assert result == "STARBUCKS STORE #456"

    def test_embedded_ssn_stripped(self):
        result = sanitize_description("REF 123-45-6789 PAYMENT")
        assert "123-45-6789" not in result
        assert "***-**-****" in result

    def test_mask_payees_off(self):
        result = sanitize_description("ZELLE TO John Smith", mask_payees=False)
        assert "John Smith" in result  # not masked when toggle off

    def test_empty_description(self):
        assert sanitize_description("") == ""

    def test_none_description(self):
        assert sanitize_description(None) == ""


# ============================================================
# SANITIZE TEXT (full document)
# ============================================================

class TestSanitizeText:

    def test_strips_account_number(self):
        text = "Account: 1234567890123"
        result = sanitize_text(text)
        assert "1234567890123" not in result
        assert "****0123" in result

    def test_strips_ssn(self):
        text = "SSN: 123-45-6789"
        result = sanitize_text(text)
        assert "123-45-6789" not in result
        assert "***-**-****" in result

    def test_strips_address(self):
        text = "123 Main Street Anytown 12345"
        result = sanitize_text(text)
        assert "Main Street" not in result
        assert "REDACTED" in result

    def test_strips_account_holder_name(self):
        text = "Account Holder: John Smith\nBalance: $500"
        result = sanitize_text(text, client_name="Client A")
        assert "John Smith" not in result
        assert "Client A" in result

    def test_masks_zelle_in_text(self):
        text = "Transaction: ZELLE TO Mike Johnson\nAmount: $50"
        result = sanitize_text(text, mask_payees=True)
        assert "Mike" not in result
        assert "Johnson" not in result

    def test_no_mask_when_off(self):
        text = "ZELLE TO John Smith"
        result = sanitize_text(text, mask_payees=False)
        assert "John Smith" in result

    def test_empty(self):
        assert sanitize_text("") == ""

    def test_none(self):
        assert sanitize_text(None) == ""


# ============================================================
# SANITIZE FILENAME
# ============================================================

class TestSanitizeFilename:

    def test_chase_account_number(self):
        result = sanitize_filename("Chase7721_Activity20250101.CSV")
        assert "7721" not in result
        assert "****" in result

    def test_no_account_number(self):
        result = sanitize_filename("BankSummary_Client_2025.xlsx")
        assert result == "BankSummary_Client_2025.xlsx"

    def test_empty(self):
        assert sanitize_filename("") == ""


# ============================================================
# DETECT PII
# ============================================================

class TestDetectPII:

    def test_detects_ssn(self):
        findings = detect_pii("My SSN is 123-45-6789")
        types = [f["type"] for f in findings]
        assert "SSN" in types

    def test_detects_account_number(self):
        findings = detect_pii("Account 1234567890")
        types = [f["type"] for f in findings]
        assert "Account Number" in types

    def test_detects_personal_payee(self):
        findings = detect_pii("ZELLE TO John Smith for rent")
        types = [f["type"] for f in findings]
        assert "Personal Payee Name" in types

    def test_no_findings_on_clean_text(self):
        findings = detect_pii("AMAZON PURCHASE $45.99")
        assert len(findings) == 0
