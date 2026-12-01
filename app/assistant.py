"""Retrieval-based security assistant — NOT a generative LLM.

Uses TF-IDF cosine similarity over data/threat_kb.json. Every answer cites
the KB entries it used (by ID) and lists their mitigations as recommended
defensive actions. If nothing matches well, it says so.
"""
import json
import os
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

KB_PATH = os.path.join(os.path.dirname(__file__), "..", "data", "threat_kb.json")

def load_kb():
    with open(KB_PATH) as f:
        return json.load(f)

_kb = None
_vectorizer = None
_matrix = None

def _ensure_index():
    global _kb, _vectorizer, _matrix
    if _kb is not None:
        return
    _kb = load_kb()
    docs = [f"{e['title']} {e['tactic']} {e['description']} {' '.join(e['mitigations'])}" for e in _kb]
    _vectorizer = TfidfVectorizer(stop_words="english")
    _matrix = _vectorizer.fit_transform(docs)

def ask(question, context=""):
    """Return {answer, citations:[KB ids], recommended_actions, scores}."""
    _ensure_index()
    query = f"{question} {context}".strip()
    if not query:
        return {"answer": "Ask about a threat, event or incident — for example 'what is a brute-force attack?'",
                "citations": [], "recommended_actions": [], "scores": []}
    qv = _vectorizer.transform([query])
    sims = cosine_similarity(qv, _matrix)[0]
    ranked = sorted(range(len(_kb)), key=lambda i: sims[i], reverse=True)[:3]
    top = [(i, float(sims[i])) for i in ranked if sims[i] > 0.05]
    if not top:
        return {"answer": "I could not find a relevant entry in the local threat knowledge base for that question. Try asking about brute force, exfiltration, port scanning, off-hours access, phishing or malware.",
                "citations": [], "recommended_actions": [], "scores": []}
    entries = [_kb[i] for i, _ in top]
    citations = [e["id"] for e in entries]
    actions = []
    for e in entries:
        actions.extend(e["mitigations"])
    answer = (
        "Retrieval-based answer (no generative LLM) — based on the local knowledge base:\n"
        + "\n".join(f"- {e['title']} [{e['id']}]: {e['description']}" for e in entries)
    )
    return {"answer": answer, "citations": citations,
            "recommended_actions": list(dict.fromkeys(actions))[:6],
            "scores": [{"kb_id": _kb[i]["id"], "score": round(s, 3)} for i, s in top]}
