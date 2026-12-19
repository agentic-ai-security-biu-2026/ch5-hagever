"""The Unicode script of a character, from unicodedata alone (no extra dependency).

Close enough for SAN's rules: letters are named by their script ("CYRILLIC SMALL LETTER A"), combining marks are
`Inherited`, and everything that is not a letter (digits, punctuation, symbols) is `Common`.
"""
import unicodedata

SCRIPTS = ("LATIN", "CYRILLIC", "GREEK", "HEBREW", "ARABIC", "ARMENIAN", "GEORGIAN", "CHEROKEE", "COPTIC",
           "DEVANAGARI", "THAI", "HANGUL", "HIRAGANA", "KATAKANA", "CJK", "ETHIOPIC", "SYRIAC", "THAANA")


def script(ch: str) -> str:
    cat = unicodedata.category(ch)
    if cat.startswith("M"):
        return "Inherited"
    if not cat.startswith("L"):
        return "Common"
    words = unicodedata.name(ch, "").split()
    for w in words:
        if w in SCRIPTS:
            return "Han" if w == "CJK" else w.capitalize()
    return "Unknown"  # mathematical alphanumerics, rare scripts: never one of the allowed ones
