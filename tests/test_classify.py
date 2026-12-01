from scopeguard.classify import (classify_text, glob_match, luhn_valid, redact, verhoeff_check_digit,
                                 verhoeff_valid)


def make_aadhaar(prefix="23456789012"):
    return prefix + verhoeff_check_digit(prefix)


def test_verhoeff_roundtrip_and_single_digit_error():
    a = make_aadhaar()
    assert verhoeff_valid(a)
    wrong = a[:-1] + str((int(a[-1]) + 1) % 10)
    assert not verhoeff_valid(wrong)
    swapped = a[0] + a[2] + a[1] + a[3:]  # Verhoeff also catches adjacent swaps
    assert swapped == a or not verhoeff_valid(swapped)


def test_twelve_digits_without_checksum_is_not_aadhaar():
    a = make_aadhaar()
    bad = a[:-1] + str((int(a[-1]) + 3) % 10)
    assert "aadhaar" not in classify_text(f"Loan account {bad}").tags
    assert "aadhaar" in classify_text(f"Aadhaar {a[:4]} {a[4:8]} {a[8:]}").tags


def test_pan_card_and_levels():
    assert luhn_valid("4111111111111111")
    c = classify_text("PAN ABCPE1234K card 4111 1111 1111 1111")
    assert set(c.tags) >= {"pan", "card"}
    assert c.sensitivity == "restricted"
    assert classify_text("PAN ABCPE1234K only").sensitivity == "confidential"
    assert classify_text("meeting notes about Q4 targets").sensitivity == "internal"


def test_redaction_never_leaks_full_aadhaar():
    a = make_aadhaar()
    out = redact(f"id {a} pan ABCPE1234K mail a.b@lender.in")
    assert a not in out and out.endswith("[EMAIL]")
    assert "XXXX-XXXX-" + a[-4:] in out and "[PAN]" in out


def test_glob_segments():
    assert glob_match("loans://LN-1042/kyc", "loans://LN-1042/*")
    assert not glob_match("loans://LN-1042/kyc/extra", "loans://LN-1042/*")
    assert glob_match("loans://LN-1042/kyc/extra", "loans://LN-1042/**")
    assert not glob_match("loans://LN-10423/kyc", "loans://LN-1042/**")
