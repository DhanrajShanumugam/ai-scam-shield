"""Practical next steps and where to report (India-focused)."""
REPORT_LINKS = [
    ("National Cyber Crime Reporting Portal", "https://cybercrime.gov.in"),
    ("Sanchar Saathi: report suspicious calls/SMS", "https://sancharsaathi.gov.in"),
]
HELPLINE = "Cyber fraud helpline in India: dial 1930"

COMMON = [
    "Do not click links, open attachments or install apps from this message.",
    "Verify independently: contact the organisation using the number or app you already trust, not the one in the message.",
]
BY_CATEGORY = {
    "Phishing": ["Never share OTP, PIN, CVV or passwords with anyone. Banks never ask for them.",
                 "If you already entered details, change that password now and call your bank's official number."],
    "Delivery/KYC": ["Banks do not ask you to complete KYC through links in SMS. Visit the branch or the official app.",
                     "For parcels, check the tracking number only on the courier's official website."],
    "Payment/UPI": ["You never need a UPI PIN or to approve a 'collect request' to receive money.",
                    "If money was sent, call your bank immediately and report on 1930."],
    "Prize/Lottery": ["You cannot win a contest you never entered, and real prizes never need a fee.",
                      "Delete the message and block the sender."],
    "Investment/Crypto": ["No investment can guarantee returns. Check the firm on the SEBI website before investing.",
                          "Do not join 'VIP' Telegram/WhatsApp groups promising profits."],
    "Fake Job": ["A genuine employer never charges a registration, training or security fee.",
                 "Check the company on its official website; do not let hiring move to WhatsApp."],
    "Impersonation": ["Police, CBI, customs and courts never arrest people over a call or video chat. Hang up.",
                      "Never install AnyDesk, TeamViewer or similar apps on someone's request."],
}


def advise(assessment):
    level, cat = assessment["level"], assessment["category"]
    if level == "Low":
        actions = ["No strong warning signs were found, but that does not prove it is safe.",
                   "If it asks for money, data or a click, verify through an official channel first."]
        return {"actions": actions, "report_links": REPORT_LINKS[:1], "helpline": HELPLINE}
    actions = list(COMMON) + BY_CATEGORY.get(cat, [])
    if level in ("High", "Critical"):
        actions += ["Block the sender and tell a family member or friend about it.",
                    "If you shared money or data, act now: call your bank, then report at cybercrime.gov.in or on 1930."]
    else:
        actions.append("Treat it as suspicious until you have verified it through an official channel.")
    return {"actions": actions, "report_links": REPORT_LINKS, "helpline": HELPLINE}
