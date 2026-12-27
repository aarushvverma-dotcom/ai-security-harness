
import requests
import chromadb
import hashlib

from pathlib import Path

# Configuration
OLLAMA_URL = "http://localhost:11434/api/embeddings"
EMBEDDING_MODEL = "nomic-embed-text"

KNOWLEDGE_FOLDER = Path("knowledge")
DATABASE_FOLDER = Path("chroma_db")

COLLECTION_NAME = "cybersecurity_knowledge"


# Connect to persistent ChromaDB storage
client = chromadb.PersistentClient(
    path=str(DATABASE_FOLDER)
)

collection = client.get_or_create_collection(
    name=COLLECTION_NAME,
    metadata={"hnsw:space": "cosine"}
)


def get_embedding(text, is_query=False):

    prefix = "search_query: " if is_query else "search_document: "

    response = requests.post(
        OLLAMA_URL,
        json={
            "model": EMBEDDING_MODEL,
            "prompt": prefix + text
        },
        timeout=120
    )

    response.raise_for_status()

    return response.json()["embedding"]


def create_chunks(content):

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

    return chunks


def create_document_id(source, content):

    unique_text = source + content

    return hashlib.sha256(
        unique_text.encode("utf-8")
    ).hexdigest()


def index_documents():

    documents = []

    for file_path in KNOWLEDGE_FOLDER.glob("*.md"):

        content = file_path.read_text(
            encoding="utf-8"
        )

        chunks = create_chunks(content)

        for chunk in chunks:

            documents.append({
                "id": create_document_id(
                    file_path.name,
                    chunk
                ),
                "source": file_path.name,
                "text": chunk
            })

    existing = collection.get()

    existing_ids = set(existing["ids"])

    new_ids = {
        document["id"]
        for document in documents
    }

    # Remove documents that no longer exist
    stale_ids = existing_ids - new_ids

    if stale_ids:
        collection.delete(ids=list(stale_ids))

    # Only embed documents that are new or changed
    documents_to_add = [
        document for document in documents
        if document["id"] not in existing_ids
    ]

    for document in documents_to_add:

        embedding = get_embedding(document["text"])

        collection.add(
            ids=[document["id"]],
            embeddings=[embedding],
            documents=[document["text"]],
            metadatas=[{
                "source": document["source"]
            }]
        )

    print("\nKnowledge indexing complete.")
    print(f"Total sections: {len(documents)}")
    print(f"New sections embedded: {len(documents_to_add)}")
    print(f"Stored sections: {collection.count()}")


def search_knowledge(question):

    if collection.count() == 0:
        print("The knowledge database is empty.")
        return

    question_embedding = get_embedding(
        question,
        is_query=True
    )

    results = collection.query(
        query_embeddings=[question_embedding],
        n_results=min(3, collection.count()),
        include=[
            "documents",
            "metadatas",
            "distances"
        ]
    )

    print("\nMOST RELEVANT RESULTS:")

    for i in range(len(results["ids"][0])):

        distance = results["distances"][0][i]

        similarity = 1 - distance

        print("\nSource:", results["metadatas"][0][i]["source"])
        print("Similarity:", round(similarity, 4))
        print("Content:", results["documents"][0][i])


if __name__ == "__main__":

    print("=" * 45)
    print("    PERSISTENT CYBERSECURITY DATABASE")
    print("=" * 45)

    index_documents()

    print("\nDatabase ready.")
    print("Type 'exit' to quit.")

    while True:

        question = input("\nWhat would you like to investigate? ").strip()

        if question.lower() == "exit":
            print("Goodbye!")
            break

        if not question:
            continue

        try:
            search_knowledge(question)

        except requests.exceptions.RequestException as error:
            print("\nOllama connection error:", error)

        except Exception as error:
            print("\nDatabase error:", error)
