# SPDX-FileCopyrightText: 2026 Bora Eresici
# SPDX-License-Identifier: Apache-2.0
"""License text pre-filter for upstream skill sources (S2.1).

This is a heuristic pre-filter, not proof: text matching cannot prove that no rider
exists, so every accepted source still needs human approval (S2.4). It is built to
fail closed. A file is accepted as license L only if its lines are, in order:

  preamble   blank lines, a title, at most 5 short copyright lines (a year or (c)/©,
             then an owner name, no second sentence), "All rights reserved."
  body       the canonical text of L (NFKC, invisible characters dropped, case and
             whitespace ignored)
  postamble  nothing; for Apache-2.0 optionally the standard appendix

Anything else fails: riders, extra sentences, second licenses, non-Latin letters
(homoglyphs) outside the body. MPL-2.0 is never auto-accepted (manual review).
`copyright_lines()` returns the accepted copyright lines so a human sees them.
"""
from __future__ import annotations

import os
import re
import unicodedata

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))

MIT_BODY = """Permission is hereby granted, free of charge, to any person obtaining a copy of this software and
associated documentation files (the "Software"), to deal in the Software without restriction, including without
limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the
Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:
The above copyright notice and this permission notice shall be included in all copies or substantial portions of
the Software. THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT
NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO
EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN
ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
DEALINGS IN THE SOFTWARE."""

_BSD_DISCLAIMER = """THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR
IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A
PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY
DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR
OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH
DAMAGE."""
_BSD_12 = """Redistribution and use in source and binary forms, with or without modification, are permitted provided
that the following conditions are met: 1. Redistributions of source code must retain the above copyright notice,
this list of conditions and the following disclaimer. 2. Redistributions in binary form must reproduce the above
copyright notice, this list of conditions and the following disclaimer in the documentation and/or other
materials provided with the distribution."""
BSD2_BODY = _BSD_12 + " " + _BSD_DISCLAIMER
BSD3_BODY = _BSD_12 + """ 3. Neither the name of the copyright holder nor the names of its contributors may be used
to endorse or promote products derived from this software without specific prior written permission. """ + _BSD_DISCLAIMER

_FORMAT = {"Cf", "Cc", "Co", "Cs", "Cn"}
MAX_COPYRIGHT_LINES = 5
_TITLES = re.compile(
    r"(?:the )?mit license(?: \(mit\))?|mit|(?:the )?bsd [23]-clause license|bsd [23]-clause|"
    r"(?:the )?(?:new |simplified |revised )?bsd license|apache license|version 2\.0, january 2004|"
    r"https?://www\.apache\.org/licenses/?")
# Copyright line: marker, optional year list, then a short owner name. No second sentence:
# a full stop is only allowed after a known company suffix or at the very end.
_CR_HEAD = re.compile(r"(?:copyright\s*(?:\(c\)|©)?|\(c\)|©)\s*", re.I)
_YEARS = re.compile(r"\d{4}(?:\s*[-–,]\s*\d{4})*,?\s*")
_OWNER = re.compile(r"[A-Za-z0-9 ,&'()@<>/:+._-]{1,120}")
_LOWER_OK = {"and", "of", "the", "for", "et", "al", "contributors", "authors", "developers", "team", "project",
             "inc", "ltd", "llc", "corp", "co", "gmbh", "pbc", "plc", "ag", "pty", "by", "its", "affiliates", "present"}
_ABBREV = re.compile(r"\b(?:inc|ltd|llc|corp|co|gmbh|pbc|plc|ag|s\.a|b\.v|et al|pty)\.", re.I)
_RESERVED = re.compile(r"all rights reserved\.?", re.I)


def normalize(text: str) -> str:
    """NFKC, drop invisible/format characters, unify quotes and dashes, lower-case, collapse space."""
    t = unicodedata.normalize("NFKC", text)
    t = "".join(" " if c in "\t\n\r\f\v" else c for c in t
                if unicodedata.category(c) not in _FORMAT or c in "\t\n\r\f\v")
    t = t.translate(str.maketrans({"‘": "'", "’": "'", "“": '"', "”": '"',
                                   "–": "-", "—": "-", "‐": "-", "‑": "-"}))
    t = re.sub(r"[*#>`_=]+", " ", t)  # Markdown decoration
    return re.sub(r"\s+", " ", t).strip().lower()


def _latin_only(s: str) -> bool:
    for c in unicodedata.normalize("NFKC", s):
        if c.isalpha() and not unicodedata.name(c, "").startswith("LATIN"):
            return False
    return True


_LICENSE_WORDS = re.compile(
    r"(?i)\b(?:use|used|usage|only|licen[cs]e[ds]?|licensing|commercial|permission|permitted|grant(?:ed|s)?|"
    r"terms?|agreement|evaluation|production|redistribut\w*|restrict\w*|prohibit\w*|paid|fee|subscription|"
    r"except|unless|non|trial|personal|internal|copyleft|non" r"commercial|non-" r"commercial|solely|purposes?|"
    r"resale|resell\w*|sale|proprietary|confidential|derivatives?|derivative|unlicensed|sublicens\w*|"
    r"forbidden|academic|research|outside|not|without|limited|may|must|shall|allowed|reserved|"
    r"private|exclusive\w*|educational|sell|copy|copying|distribut\w*|modif\w*|rights?)\b")
_SUFFIX = r"(?:inc|ltd|llc|corp|co|gmbh|pbc|plc|ag|pty|s\.a|b\.v)\.?"


def _is_copyright_line(line: str) -> bool:
    s = re.sub(r"^[\s#*>-]+", "", line).strip()
    m = _CR_HEAD.match(s)
    if not m or not _latin_only(s):
        return False
    rest = s[m.end():]
    y = _YEARS.match(rest)
    owner = rest[y.end():] if y else rest
    owner = _RESERVED.sub("", owner).strip()
    if not owner or not _OWNER.fullmatch(owner) or len(owner.split()) > 10:
        return False
    # Strip e-mail and URL tokens, then: at most 8 words, every lower-case word must be a
    # connector or company word, and no second sentence (a "." is only allowed right after a
    # company abbreviation, and only names may follow it).
    # RT1-06: text in <...> must be an e-mail address or a URL, and the owner may not use
    # licence vocabulary (a rider dressed up as a company name).
    # RT1 review issue 6: shape, not only words. <...> and (...) hold only an e-mail address or a
    # bare host URL; a comma only before a company suffix; at most 6 owner words.
    contact = r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+|https?://[\w-]+(?:\.[\w-]+)+/?"
    for inner in re.findall(r"<([^>]*)>|\(([^)]*)\)", owner):
        inner = (inner[0] or inner[1]).strip()
        if not re.fullmatch(contact, inner):
            return False
    if re.search(r"[<>()]", re.sub(r"<[^>]*>|\([^)]*\)", "", owner)):
        return False
    if re.search(r"https?://\S*?[\w-]/[^\s>)]", owner):
        return False  # URL with a path
    if _LICENSE_WORDS.search(re.sub(r"<[^>]*>|\([^)]*\)|\S+@\S+|https?://\S+", " ", owner)):
        return False
    bare = re.sub(r"<[^>]*>|\([^)]*\)|\S+@\S+|https?://\S+", " ", owner)
    bare = re.sub(r"^\s*-\s*present\b", " ", bare, flags=re.I)
    bare = re.sub(r",\s*" + _SUFFIX + r"(?=\s|$|,)", " ", bare, flags=re.I)
    if "," in bare.strip(" ,"):
        return False
    if len(re.findall(r"[A-Za-z][A-Za-z'.-]*", bare)) > 6:
        return False
    probe = re.sub(r"<[^>]*>|\S+@\S+|https?://\S+|\b[\w-]+(?:\.[\w-]+)+/?", " ", owner)
    probe = probe.replace("(", " ").replace(")", " ")
    words = re.findall(r"[A-Za-z][A-Za-z'.-]*", probe)
    if len(words) > 8:
        return False
    if re.search(r"\b(?:inc|ltd|llc|corp|co|gmbh|pbc|plc|ag|pty)\.\s*[A-Za-z]", probe, re.I):
        return False  # a new word after "Corp." starts a second sentence
    for w in words:
        core = w.strip(".'-").lower()
        if w[0].islower() and core not in _LOWER_OK:
            return False
    probe = _ABBREV.sub(",", probe).rstrip(" .,").strip()
    return "." not in probe and ";" not in probe and ":" not in probe


def _is_preamble_line(line: str) -> bool:
    s = line.strip()
    if not s or re.fullmatch(r"[-=#*_~\s]+", s):
        return True
    n = normalize(s)
    return bool(_TITLES.fullmatch(n) or _RESERVED.fullmatch(n) or _is_copyright_line(s))


def _split(raw: str, body_norm: str):
    """Finds the body as a run of whole lines; returns (preamble lines, postamble lines) or None."""
    lines = raw.splitlines()
    head = body_norm[:60]
    for k in range(len(lines)):
        if not normalize(" ".join(lines[k:k + 3])).startswith(head[:20]):
            continue
        if not normalize(" ".join(lines[k:])).startswith(head):
            continue
        acc = ""
        for m in range(k, len(lines)):
            acc = normalize(acc + " " + lines[m])
            if acc == body_norm:
                return lines[:k], lines[m + 1:]
            if not body_norm.startswith(acc):
                break
        return None
    return None


def _check(raw: str, body: str, appendix: str | None = None) -> bool:
    parts = _split(raw, normalize(body))
    if parts is None:
        return False
    pre, post = parts
    if not all(_is_preamble_line(x) for x in pre):
        return False
    if sum(1 for x in pre if _is_copyright_line(x)) > MAX_COPYRIGHT_LINES:
        return False
    if not normalize("\n".join(post)):
        return True
    if appendix is None:
        return False
    # The appendix's template copyright line may be filled in with one real copyright line.
    filled = [x for x in post if not _is_copyright_line(x) and "[yyyy]" not in x]
    template = [x for x in appendix.splitlines() if "[yyyy]" not in x]
    if sum(1 for x in post if _is_copyright_line(x)) > 1:
        return False
    return normalize("\n".join(filled)) == normalize("\n".join(template))


def _apache_parts() -> tuple[str, str, str]:
    with open(os.path.join(ROOT, "LICENSE"), encoding="utf-8") as f:
        full = f.read()
    start = full.index("TERMS AND CONDITIONS FOR USE")
    end = full.index("END OF TERMS AND CONDITIONS") + len("END OF TERMS AND CONDITIONS")
    return full[:start], full[start:end], full[end:]


def matches(text: str, spdx: str) -> bool:
    """True if text is the given license plus allowed boilerplate only (see module docstring)."""
    if spdx == "MIT":
        return _check(text, MIT_BODY)
    if spdx == "BSD-2-Clause":
        return _check(text, BSD2_BODY)
    if spdx == "BSD-3-Clause":
        return _check(text, BSD3_BODY)
    if spdx == "Apache-2.0":
        _title, terms, appendix = _apache_parts()
        return _check(text, terms, appendix)
    return False  # MPL-2.0 and anything else: manual review


def copyright_lines(text: str) -> list[str]:
    """The lines accepted as copyright statements, for the human reviewer."""
    return [x.strip()[:200] for x in text.splitlines() if _is_copyright_line(x)]
