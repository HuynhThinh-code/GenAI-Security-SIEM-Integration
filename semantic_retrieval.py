import requests
from llm_backend import LLMBackendError


class RetrievalBackendError(LLMBackendError):
    pass    
from functools import lru_cache


def embed_texts(texts):
    try:
        response = requests.post(
            "http://127.0.0.1:11434/api/embed",
            json={
                "model": "embeddinggemma:300m",
                "input": texts
            },
            timeout=120
        )

        response.raise_for_status()
        vectors = response.json()["embeddings"]

        if len(vectors) != len(texts):
            raise ValueError("Invalid number of embeddings")

        if any(len(v) != 768 for v in vectors):
            raise ValueError("Invalid embedding dimensions")

        return vectors

    except (requests.RequestException, KeyError, ValueError, TypeError) as e:
        raise RetrievalBackendError("Embedding request failed") from e

def similarity(v1, v2):
    return sum(x * y for x, y in zip(v1, v2))


@lru_cache(maxsize=1)
def embed_documents(items):
    texts = [
        f"title: {doc_id} | text: {text}"
        for doc_id, text in items
    ]

    return embed_texts(texts)


def rank_documents(prompt, docs):
    items = tuple(sorted(docs.items()))

    if not items:
        return []

    doc_vectors = embed_documents(items)

    query_vector = embed_texts([
        f"task: search result | query: {prompt}"
    ])[0]

    ranked = []

    for (doc_id, text), vector in zip(items, doc_vectors):
        score = similarity(query_vector, vector)
        ranked.append((doc_id, text, score))

    return sorted(ranked, key=lambda item: item[2], reverse=True)