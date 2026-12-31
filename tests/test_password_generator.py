"""Unit tests for wallet.utils.password_generator."""

from __future__ import annotations

import string

import pytest

from wallet.utils.password_generator import (
    CharsetFlags,
    GeneratedPassword,
    PasswordScore,
    _build_charset,
    _EFF_WORDS,
    generate,
    generate_passphrase,
    generate_with_score,
    score_password,
)


class TestCharsets:
    def test_build_charset_all(self) -> None:
        chars = _build_charset(CharsetFlags.ALL)
        assert set(string.ascii_letters + string.digits) <= set(chars)
        assert "!" in chars
        assert len(chars) == len(set(chars))

    def test_build_charset_ambiguous_flag(self) -> None:
        chars = _build_charset(CharsetFlags.ALPHANUM, exclude_ambiguous=True)
        assert not (set("0O1lI") & set(chars))
        assert "a" in chars and "9" in chars

    def test_build_charset_ambiguous_bitflag(self) -> None:
        chars = _build_charset(CharsetFlags.ALL | CharsetFlags.AMBIGUOUS)
        assert not (set("0O1lI") & set(chars))

    def test_eff_wordlist_size(self) -> None:
        assert len(_EFF_WORDS) >= 200
        assert len(set(_EFF_WORDS)) > 200


class TestGenerate:
    def test_default_length_and_classes(self) -> None:
        pwd = generate()
        assert len(pwd) == 20
        assert any(c in string.ascii_lowercase for c in pwd)
        assert any(c in string.ascii_uppercase for c in pwd)
        assert any(c in string.digits for c in pwd)
        assert any(c in "!@#$%^&*()-_=+[]{}|;:,.<>?" for c in pwd)

    def test_length_clamping(self) -> None:
        assert len(generate(length=1)) == 8
        assert len(generate(length=3, flags=CharsetFlags.DIGITS)) == 8
        assert len(generate(length=9999, flags=CharsetFlags.DIGITS)) == 512

    @pytest.mark.parametrize(
        ("flags", "expected_pool"),
        [
            (CharsetFlags.LOWERCASE, string.ascii_lowercase),
            (CharsetFlags.UPPERCASE, string.ascii_uppercase),
            (CharsetFlags.DIGITS, string.digits),
        ],
    )
    def test_single_class(self, flags: CharsetFlags, expected_pool: str) -> None:
        pwd = generate(length=32, flags=flags)
        assert len(pwd) == 32
        assert set(pwd) <= set(expected_pool)

    def test_exclude_chars(self) -> None:
        pwd = generate(length=64, exclude_chars="aeiouAEIOU0123456789")
        assert not any(c in "aeiouAEIOU0123456789" for c in pwd)

    def test_empty_pool_raises(self) -> None:
        with pytest.raises(ValueError, match="No characters available"):
            generate(flags=CharsetFlags.DIGITS, exclude_chars=string.digits)

    def test_uniqueness(self) -> None:
        assert len({generate() for _ in range(10)}) == 10


class TestGeneratePassphrase:
    def test_default(self) -> None:
        phrase = generate_passphrase()
        words = phrase.split("-")
        assert len(words) == 6
        assert phrase[-2:].isdigit() and 10 <= int(phrase[-2:]) <= 99

    def test_custom_separator_capitalize_no_number(self) -> None:
        phrase = generate_passphrase(
            word_count=5, separator=" ", capitalize=True, append_number=False
        )
        words = phrase.split(" ")
        assert len(words) == 5
        assert all(w[0].isupper() for w in words)

    def test_custom_wordlist(self) -> None:
        phrase = generate_passphrase(
            word_count=4, wordlist=["alpha", "beta", "gamma", "delta"], append_number=False
        )
        assert set(phrase.split("-")) <= {"alpha", "beta", "gamma", "delta"}

    def test_word_count_too_small(self) -> None:
        with pytest.raises(ValueError, match="at least 4"):
            generate_passphrase(word_count=3)

    def test_empty_wordlist(self) -> None:
        with pytest.raises(ValueError, match="Wordlist is empty"):
            generate_passphrase(wordlist=[])


class TestScorePassword:
    def test_empty(self) -> None:
        sc = score_password("")
        assert isinstance(sc, PasswordScore)
        assert sc.score == 0
        assert sc.entropy_bits == 0.0
        assert sc.label == "Very Weak"
        assert sc.feedback == ["Password is empty."]

    def test_very_weak(self) -> None:
        sc = score_password("aaaa")
        assert sc.score == 0
        assert sc.label == "Very Weak"
        assert any("repeated" in f or "12 characters" in f for f in sc.feedback)

    @pytest.mark.parametrize(
        ("pwd", "expected_score"),
        [
            ("abcdefgh", 0),
            ("abcdefghij", 1),
            ("abcdefghijklmnop", 4),
            ("Abcdefghijklmnopq", 4),
            ("Tr0ub4dor&3Xylophone!9#", 4),
        ],
    )
    def test_score_bands(self, pwd: str, expected_score: int) -> None:
        assert score_password(pwd).score == expected_score
        assert score_password(pwd).label == [
            "Very Weak", "Weak", "Fair", "Strong", "Very Strong",
        ][expected_score]

    def test_common_pattern_penalty(self) -> None:
        plain = "qwertyuiopasdfghjkl"
        mixed = "QwErTyUiOpAsDfGhJkL!9#"
        assert score_password(plain).entropy_bits < score_password(mixed).entropy_bits
        assert any("repeated" in f for f in score_password("password123456").feedback)

    def test_short_penalty_and_variety(self) -> None:
        sc = score_password("aA1!aaaaa")
        assert any("12 characters" in f for f in sc.feedback)
        assert any("variety" in f for f in sc.feedback)

    def test_non_alphanumeric_only(self) -> None:
        sc = score_password("!@#$%^&*!@#$%^&*")
        assert sc.entropy_bits > 0
        assert sc.score >= 3

    def test_no_feedback_strong(self) -> None:
        sc = score_password("V7#xQ!9mP2@wR4&tY6*zB8")
        assert "Good password strength." in sc.feedback


class TestGenerateWithScore:
    def test_returns_dataclass(self) -> None:
        res = generate_with_score(length=24)
        assert isinstance(res, GeneratedPassword)
        assert len(res.password) == 24
        assert isinstance(res.score, PasswordScore)
        assert res.score.label in {"Fair", "Strong", "Very Strong"}
