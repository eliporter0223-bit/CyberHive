def calculate_threat_score(logins, paths, alerts):
    score = (logins * 3) + (paths * 10) + (alerts * 15)

    score = min(score, 100)

    if score >= 80:
        risk = "Critical"
    elif score >= 50:
        risk = "High"
    elif score >= 20:
        risk = "Medium"
    else:
        risk = "Low"

    return score, risk
