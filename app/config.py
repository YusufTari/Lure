"""All of Lure's tuning knobs live here, in one place.

Every check gets a weight (how many points it adds to the 0-100 risk score).
Changing a number here changes the scoring everywhere, and nothing else.
"""

WEIGHTS = {
    "spf_fail": 15,
    "spf_softfail": 8,
    "dkim_fail": 12,
    "dmarc_fail": 20,
    "reply_to_mismatch": 15,
    "return_path_mismatch": 10,
    "display_name_spoof": 25,
    "lookalike_homoglyph": 30,
    "brand_in_domain": 20,
    "punycode_domain": 20,
    "link_text_mismatch": 30,
    "link_ip_address": 15,
    "risky_attachment": 25,
    "double_extension": 15,
    "urgency_many": 8,
    "urgency_one": 4,
}

# Verdict bands (score out of 100)
PHISHING_AT = 60
SUSPICIOUS_AT = 30
LOW_CONFIDENCE_MARGIN = 5  # within this many points of a band edge

# Brands that phishers love, and the domains they really use.
BRANDS = {
    "paypal": {"paypal.com"},
    "microsoft": {"microsoft.com", "live.com", "outlook.com", "office.com"},
    "apple": {"apple.com", "icloud.com"},
    "amazon": {"amazon.com", "amazon.co.uk"},
    "google": {"google.com", "gmail.com"},
    "netflix": {"netflix.com"},
    "docusign": {"docusign.com", "docusign.net"},
    "dhl": {"dhl.com"},
    "fedex": {"fedex.com"},
    "chase": {"chase.com"},
    "wellsfargo": {"wellsfargo.com"},
}

RISKY_EXTENSIONS = {
    "exe", "scr", "js", "vbs", "bat", "cmd", "msi", "jar", "hta", "lnk",
    "iso", "ps1", "docm", "xlsm", "pptm",
}
DOCUMENT_EXTENSIONS = {"pdf", "doc", "docx", "xls", "xlsx", "txt", "jpg", "png"}

URGENCY_PHRASES = [
    "urgent", "immediately", "within 24 hours", "account will be suspended",
    "verify your account", "action required", "final notice", "suspended",
    "unusual activity", "confirm your identity",
]