
import requests
import numpy as np
from pathlib import Path

# Model configuration
EMBEDDING_URL = "http://localhost:11434/api/embeddings"
EMBEDDING_MODEL = "nomic-embed-text"

KNOWLEDGE_FOLDER = Path("knowledge")


def get_embedding(text):

    response = requests.post(
        EMBEDDING_URL,
        json={
            "model": EMBEDDING_MODEL,
            "prompt": text
        },
        timeout=120
    )

    response.raise_for_status()

    return np.array(
        response.json()["embedding"],
        dtype=np.float32
    )


def cosine_similarity(vector_a, vector_b):

    denominator = (
        np.linalg.norm(vector_a)
        * np.linalg.norm(vector_b)
    )

    if denominator == 0:
        return 0.0

    return float(
        np.dot(vector_a, vector_b) / denominator
    )


def load_documents():

    documents = []

    for file_path in KNOWLEDGE_FOLDER.glob("*.md"):

        content = file_path.read_text(encoding="utf-8")

        paragraphs = [
            paragraph.strip()
            for paragraph in content.split("\n\n")
            if paragraph.strip()
        ]

        chunks = []

        current_chunk = ""

        for paragraph in paragraphs:

            if len(current_chunk) + len(paragraph) < 700:

                if current_chunk:
                    current_chunk += "\n\n"

                current_chunk += paragraph

            else:

                if current_chunk:
                    chunks.append(current_chunk)

                current_chunk = paragraph

        if current_chunk:
            chunks.append(current_chunk)

        for chunk in chunks:

            documents.append({
                "source": file_path.name,
                "text": chunk
            })

    return documents


def search_knowledge(question, documents):

    question_vector = get_embedding(question)

    results = []

    for document in documents:

        document_vector = get_embedding(
            document["text"]
        )

        score = cosine_similarity(
            question_vector,
            document_vector
        )

        results.append({
            "source": document["source"],
            "text": document["text"],
            "score": score
        })

    results.sort(
        key=lambda item: item["score"],
        reverse=True
    )

    # Return only sufficiently relevant results
    return [
        result for result in results
        if result["score"] >= 0.35
    ][:3]


if __name__ == "__main__":

    print("=" * 45)
    print("       SEMANTIC CYBERSECURITY SEARCH")
    print("=" * 45)

    documents = load_documents()

    print(f"\nLoaded {len(documents)} document sections.")

    if not documents:
        print("No documents found in the knowledge folder.")
        exit()

    question = input(
        "\nWhat would you like to investigate? "
    )

    results = search_knowledge(question, documents)

    print("\nMOST RELEVANT RESULTS:")

    if results:

        for result in results:

            print("\nSource:", result["source"])
            print("Similarity:", round(result["score"], 4))
            print("Content:", result["text"])

    else:

        print("No sufficiently relevant documents found.")
