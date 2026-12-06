"""Turns raw findings into a score, level, category and confidence."""
LEVELS = [(75, "Critical"), (50, "High"), (25, "Medium"), (0, "Low")]
DECAY = 0.75  # diminishing returns so many weak signals don't snowball


def _combos(ids):
    has_link = bool(ids & {"contains_link", "shortener"})
    pressure = bool(ids & {"urgency", "threat"})
    out = []
    if pressure and "credential" in ids and has_link:
        out.append(("Urgency + credential request + link", 15))
    if "payment" in ids and ids & {"prize", "job_bait", "income_promise", "invest", "delivery"}:
        out.append(("Upfront payment demanded for a prize, job, parcel or investment", 10))
    if ids & {"legal_threat", "impersonation"} and ids & {"payment", "secrecy"}:
        out.append(("Authority figure + payment or secrecy", 10))
    return out


def level_for(score):
    return next(name for floor, name in LEVELS if score >= floor)


def assess(findings):
    ordered = sorted(findings, key=lambda f: f["weight"], reverse=True)
    score = sum(f["weight"] * DECAY ** i for i, f in enumerate(ordered))
    ids = {f["id"] for f in findings}
    boosts = _combos(ids)
    score = int(round(min(100, score + sum(b for _, b in boosts))))

    cat_scores = {}
    for f in findings:
        if f["category"] != "General":
            cat_scores[f["category"]] = cat_scores.get(f["category"], 0) + f["weight"]
    if len(cat_scores) > 1 and "upi_refund" not in ids and "Payment/UPI" in cat_scores:
        cat_scores["Payment/UPI"] *= 0.5   # a fee is a tactic; prefer the specific scam type
    category = max(cat_scores, key=cat_scores.get) if cat_scores and score >= 15 else "Unknown"

    tactics = sorted({f["tactic"] for f in findings})
    if not findings:
        confidence = "Low"
    elif (len(tactics) >= 4 or len(findings) >= 4) and score >= 50:
        confidence = "High"
    elif len(tactics) >= 2 or len(findings) >= 3:
        confidence = "Medium"
    else:
        confidence = "Low"
    return {"score": score, "level": level_for(score), "category": category, "confidence": confidence,
            "tactics": tactics, "boosts": [b for b, _ in boosts], "findings": ordered,
            "category_scores": cat_scores}
