from urllib.parse import urlsplit
import ipaddress
import re

SUSPICIOUS_WORDS = (
    "login", "verify", "account",
    "password", "update", "secure",
)

SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com",
    "t.co", "is.gd", "ow.ly",
}

PHISHING_THRESHOLD = 1


def analyze_url(raw_url: str) -> dict:
    """Analyze a URL using simple, rule-based indicators."""

    raw_url = raw_url.strip()

    if not raw_url:
        raise ValueError("Please enter a URL.")

    # Add a scheme if missing.
    candidate = raw_url if "://" in raw_url else "https://" + raw_url
    parsed = urlsplit(candidate)

    host = (parsed.hostname or "").lower().rstrip(".")

    if not host:
        raise ValueError("The URL does not contain a valid host name.")

    reasons = []

    # Rule 1: IP address
    try:
        ipaddress.ip_address(host)
        reasons.append(
            "The host is an IP address rather than a domain name."
        )
    except ValueError:
        pass

    # Rule 2: @ symbol
    if "@" in parsed.netloc:
        reasons.append(
            "The URL contains '@', which can make the destination "
            "harder to recognize."
        )

    # Rule 3: URL length
    if len(raw_url) > 75:
        reasons.append(
            "The URL is unusually long (more than 75 characters)."
        )

    # Rule 4: Many host labels
    labels = [
        part for part in host.split(".")
        if part and part != "www"
    ]

    if len(labels) >= 5:
        reasons.append(
            "The host contains five or more labels, excluding www."
        )

    # Rule 5: Account-related words
    searchable_text = (
        host + parsed.path + "?" + parsed.query
    ).lower()

    found_words = sorted({
        word
        for word in SUSPICIOUS_WORDS
        if re.search(
            rf"(?<![a-z]){re.escape(word)}(?![a-z])",
            searchable_text,
        )
    })

    if found_words:
        reasons.append(
            "The URL contains account-related words: "
            + ", ".join(found_words)
            + "."
        )

    # Rule 6: URL shortener
    if host in SHORTENER_DOMAINS:
        reasons.append(
            "The URL uses a link-shortening domain, which hides "
            "the final destination."
        )

    # Rule 7: Long hostname
    if len(host) > 30:
        reasons.append("The hostname is unusually long.")

    # Rule 8: Multiple hyphens
    if host.count("-") >= 2:
        reasons.append("The hostname contains multiple hyphens.")

    # Rule 9: Excessive digits
    if not re.fullmatch(r"[0-9.]+", host):
        if sum(char.isdigit() for char in host) >= 4:
            reasons.append("The hostname contains excessive digits.")

    # Rule 10: Free hosting platforms
    hosting_domains = {
        "github.io",
        "pages.dev",
        "netlify.app",
        "vercel.app",
        "web.app",
        "firebaseapp.com",
        "blogspot.com",
    }

    if any(
            host.endswith("." + domain)
            for domain in hosting_domains
    ):
        reasons.append("The URL uses a free hosting platform.")

    score = len(reasons)

    if score >= PHISHING_THRESHOLD:
        label = "Potentially Phishing"
    else:
        label = "Likely Legitimate (low heuristic score)"

    return {
        "label": label,
        "score": score,
        "reasons": reasons,
    }


def main():
    print("Phishing URL Checker")

    while True:
        raw_url = input(
            "Enter a URL (or type q to quit): "
        ).strip()

        if raw_url.lower() in {"q", "quit", "exit"}:
            print("Goodbye.")
            break

        try:
            result = analyze_url(raw_url)

            print(f"Result: {result['label']}")
            print(
                f"Suspicion score: {result['score']} "
                f"(threshold: {PHISHING_THRESHOLD})"
            )

            if result["reasons"]:
                print("Indicators found:")
                for reason in result["reasons"]:
                    print(f" - {reason}")
            else:
                print("No configured indicators were found.")

            print()

        except ValueError as exc:
            print(f"Input error: {exc}\n")


if __name__ == "__main__":
    main()
