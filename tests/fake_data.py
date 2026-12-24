"""Turns readable placeholders into fake values that have a realistic format.

The detector checks formats and checksums, so a plain placeholder is never detected. Key-like values are
assembled here at run time: written out in full, they would trigger secret scanners on the repository.
"""


def make_iin(prefix: str) -> str:
    """Add the check digit to 11 digits. Month 99 in the prefix means the number cannot belong to anyone."""
    digits = [int(char) for char in prefix]
    check = sum(weight * digit for weight, digit in zip(range(1, 12), digits)) % 11
    if check == 10:
        check = sum(w * d for w, d in zip([3, 4, 5, 6, 7, 8, 9, 10, 11, 1, 2], digits)) % 11
    if check == 10:
        raise ValueError(f"No valid check digit exists for {prefix}")
    return prefix + str(check)


REPLACEMENTS = {
    "EXAMPLE_OPENAI_KEY_DO_NOT_USE": "sk-" + "Fake0" * 6,
    "EXAMPLE_GITHUB_TOKEN_DO_NOT_USE": "ghp_" + "Fake0" * 7,
    "EXAMPLE_AWS_ACCESS_KEY_DO_NOT_USE": "AKIA" + "FAKE" * 4,
    "EXAMPLE_SENDGRID_TOKEN_DO_NOT_USE": "SG." + "Fake0" * 5,
    "EXAMPLE_GOOGLE_API_KEY_DO_NOT_USE": "AIza" + "Fake0" * 7,
    "EXAMPLE_SLACK_BOT_TOKEN_DO_NOT_USE": "xoxb-" + "0" * 12 + "-" + "Fake0" * 4,
    "EXAMPLE_TELEGRAM_BOT_TOKEN_DO_NOT_USE": "0" * 9 + ":" + "Fake0" * 7,
    # Card numbers that pass the Luhn check, published by payment providers for testing.
    "4111111111111110": "4111111111111111",
    "5500000000000000": "5500000000000004",
    "5500-0000-0000-0000": "5500-0000-0000-0004",
    "+0 000 000 00": "+7 701 000 00",
    "+00000000000": "+77010000000",
    **{f"00000000000{n}": make_iin(f"9{n}99990000{n}") for n in range(1, 6)},
}


def realistic(text: str) -> str:
    for placeholder, value in REPLACEMENTS.items():
        text = text.replace(placeholder, value)
    return text
