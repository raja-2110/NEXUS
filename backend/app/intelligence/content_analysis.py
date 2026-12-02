import re
from collections import Counter


STOP_WORDS = {
    "a", "an", "and", "are", "as", "at", "be", "been", "but", "by", "for", "from",
    "has", "have", "he", "her", "his", "in", "is", "it", "its", "of", "on", "or",
    "our", "she", "that", "the", "their", "them", "there", "they", "this", "to",
    "was", "we", "were", "will", "with", "you", "your",
}
INJECTION_PATTERNS = (
    r"\bignore (?:all )?(?:previous|prior|above) instructions\b",
    r"\b(reveal|print|show) (?:the )?(?:system|developer) prompt\b",
    r"\b(override|disregard) (?:all )?(?:previous|prior|system) instructions\b",
    r"\bexecute (?:this )?(?:command|code)\b",
)
TOPIC_TERMS = {
    "finance": {"bank", "payment", "financial", "account", "money", "investment", "invoice"},
    "security": {"security", "privacy", "threat", "password", "malware", "phishing", "risk"},
    "technology": {"software", "technology", "browser", "data", "system", "application", "computer"},
    "health": {"health", "medical", "patient", "treatment", "disease", "doctor"},
    "education": {"education", "student", "school", "research", "learning", "study"},
}


def _sentences(text: str) -> list[str]:
    return [sentence.strip() for sentence in re.split(r"(?<=[.!?])\s+", text.strip()) if sentence.strip()]


def _rank_sentences(sentences: list[str], frequencies: Counter) -> list[str]:
    def rank(sentence: str) -> float:
        terms = [term for term in re.findall(r"[A-Za-z0-9][A-Za-z0-9_-]{2,}", sentence.lower()) if term not in STOP_WORDS]
        return sum(frequencies[term] for term in terms) / max(1, len(terms))

    return sorted(sentences, key=rank, reverse=True)


def analyze_content(text: str, question: str | None = None) -> dict:
    sentences = _sentences(text)
    words = re.findall(r"[A-Za-z0-9][A-Za-z0-9_-]{2,}", text.lower())
    frequencies = Counter(word for word in words if word not in STOP_WORDS)
    keywords = [word for word, _ in frequencies.most_common(10)]
    ranked = _rank_sentences(sentences, frequencies)
    summary = " ".join(ranked[:3])
    if len(summary) > 1200:
        summary = summary[:1197].rstrip() + "..."

    query_terms = [
        term for term in re.findall(r"[A-Za-z0-9]+", (question or "").lower())
        if term not in STOP_WORDS
    ]
    answer_matches = [
        (sum(term in sentence.lower() for term in query_terms), sentence)
        for sentence in sentences
    ]
    answer_matches = [match for match in answer_matches if match[0] > 0]
    answer = (
        max(answer_matches, key=lambda match: match[0])[1]
        if answer_matches
        else (
            "No supporting sentence was found in the supplied text. "
            "This assistant only answers from the content provided."
            if question
            else "No question was provided."
        )
    )

    topic_scores = {
        topic: sum(frequencies[term] for term in terms)
        for topic, terms in TOPIC_TERMS.items()
    }
    topics = [topic for topic, score in sorted(topic_scores.items(), key=lambda item: (-item[1], item[0])) if score]
    injection_detected = any(re.search(pattern, text, re.IGNORECASE) for pattern in INJECTION_PATTERNS)
    extracted = {
        "emails": sorted(set(re.findall(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", text, re.IGNORECASE)))[:20],
        "urls": sorted(set(re.findall(r"https?://[^\s<>\"']+", text, re.IGNORECASE)))[:20],
        "dates": sorted(set(re.findall(r"\b(?:\d{4}-\d{2}-\d{2}|\d{1,2}/\d{1,2}/\d{2,4})\b", text)))[:20],
    }

    return {
        "summary": summary or "No text was provided.",
        "keywords": keywords,
        "answer": answer,
        "topics": topics,
        "key_information": ranked[:5],
        "entities": extracted,
        "prompt_injection_detected": injection_detected,
        "provider": "local",
        "security_warnings": (
            ["Instruction-like text was found in the webpage. It was treated only as untrusted content."]
            if injection_detected
            else []
        ),
    }


def compare_content(first_text: str, second_text: str) -> dict:
    first = analyze_content(first_text)
    second = analyze_content(second_text)
    first_keywords = set(first["keywords"])
    second_keywords = set(second["keywords"])
    union = first_keywords | second_keywords
    intersection = first_keywords & second_keywords
    return {
        "first": {"summary": first["summary"], "keywords": first["keywords"], "topics": first["topics"]},
        "second": {"summary": second["summary"], "keywords": second["keywords"], "topics": second["topics"]},
        "shared_keywords": sorted(intersection),
        "first_only_keywords": sorted(first_keywords - second_keywords),
        "second_only_keywords": sorted(second_keywords - first_keywords),
        "topic_differences": {
            "shared": sorted(set(first["topics"]) & set(second["topics"])),
            "first_only": sorted(set(first["topics"]) - set(second["topics"])),
            "second_only": sorted(set(second["topics"]) - set(first["topics"])),
        },
        "keyword_jaccard_similarity": len(intersection) / len(union) if union else 1.0,
    }
