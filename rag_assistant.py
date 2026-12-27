
import requests
import chromadb

from pathlib import Path

# ==========================================
# CONFIGURATION
# ==========================================

OLLAMA_URL = "http://localhost:11434/api/chat"
EMBEDDING_URL = "http://localhost:11434/api/embeddings"

CHAT_MODEL = "qwen3:8b"
EMBEDDING_MODEL = "nomic-embed-text"

DATABASE_FOLDER = Path("chroma_db")

COLLECTION_NAME = "cybersecurity_knowledge"

TOP_K = 3

# ==========================================
# DATABASE CONNECTION
# ==========================================

client = chromadb.PersistentClient(
    path=str(DATABASE_FOLDER)
)

collection = client.get_or_create_collection(
    name=COLLECTION_NAME,
    metadata={"hnsw:space": "cosine"}
)


# ==========================================
# EMBEDDING GENERATION
# ==========================================

def get_embedding(text):

    response = requests.post(
        EMBEDDING_URL,
        json={
            "model": EMBEDDING_MODEL,
            "prompt": "search_query: " + text
        },
        timeout=120
    )

    response.raise_for_status()

    return response.json()["embedding"]


# ==========================================
# DOCUMENT RETRIEVAL
# ==========================================

def retrieve_documents(question):

    if collection.count() == 0:
        return []

    question_embedding = get_embedding(question)

    results = collection.query(
        query_embeddings=[question_embedding],
        n_results=min(TOP_K, collection.count()),
        include=[
            "documents",
            "metadatas",
            "distances"
        ]
    )

    documents = []

    for i in range(len(results["ids"][0])):

        documents.append({
            "source": results["metadatas"][0][i]["source"],
            "content": results["documents"][0][i],
            "distance": results["distances"][0][i]
        })

    return documents


# ==========================================
# AI RESPONSE GENERATION
# ==========================================

def ask_ai(question, documents):

    if documents:

        context = "\n\n".join(
            f"SOURCE: {doc['source']}\n{doc['content']}"
            for doc in documents
        )

    else:

        context = "No relevant reference documents were retrieved."

    system_prompt = """
You are a cybersecurity analysis assistant.

Your responsibilities:
- Explain cybersecurity concepts.
- Analyse defensive security information.
- Help investigate suspicious activity.
- Clearly distinguish evidence from assumptions.

When reference documents are provided:
- Use them as supporting evidence.
- Identify which source supports your claims.
- Never invent information contained in a source.
- If the sources do not answer the question, say so.

When no documents are retrieved:
- You may use your general pretrained knowledge.
- Clearly explain that no local reference was retrieved.

Safety:
- Only support authorized defensive security work.
- Never claim to have performed actions you have not performed.
- Never execute system commands.
"""

    user_prompt = f"""
REFERENCE DOCUMENTS:

{context}

USER QUESTION:

{question}
"""

    response = requests.post(
        OLLAMA_URL,
        json={
            "model": CHAT_MODEL,
            "messages": [
                {
                    "role": "system",
                    "content": system_prompt
                },
                {
                    "role": "user",
                    "content": user_prompt
                }
            ],
            "think": False,
            "stream": False,
            "options": {
                "num_predict": 600
            }
        },
        timeout=300
    )

    response.raise_for_status()

    result = response.json()

    return result["message"]["content"]


# ==========================================
# MAIN APPLICATION
# ==========================================

def main():

    print("=" * 50)
    print("       AI CYBERSECURITY ASSISTANT")
    print("=" * 50)

    print("\nLocal AI:", CHAT_MODEL)
    print("Knowledge database:", collection.count(), "sections")

    if collection.count() == 0:
        print("\nWARNING: Knowledge database is empty.")
        print("Run python vector_database.py first.")

    print("\nType 'exit' to quit.")

    while True:

        question = input("\nYou: ").strip()

        if question.lower() == "exit":
            print("Goodbye!")
            break

        if not question:
            continue

        try:

            documents = retrieve_documents(question)

            print(
                f"\nRetrieved {len(documents)} reference sections."
            )

            for document in documents:

                print(
                    f"- {document['source']} "
                    f"(distance: {document['distance']:.4f})"
                )

            print("\nThinking...")

            answer = ask_ai(question, documents)

            print("\nAI:", answer)

        except requests.exceptions.RequestException as error:

            print("\nOllama connection error:", error)

        except Exception as error:

            print("\nApplication error:", error)


if __name__ == "__main__":
    main()
