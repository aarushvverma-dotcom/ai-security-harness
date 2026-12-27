
import requests
from pathlib import Path

URL = "http://localhost:11434/api/chat"
MODEL = "qwen3:8b"

KNOWLEDGE_FOLDER = Path("knowledge")


def search_knowledge(question):

    results = []

    for file_path in KNOWLEDGE_FOLDER.glob("*.md"):

        content = file_path.read_text(encoding="utf-8")

        if any(
            word.lower() in content.lower()
            for word in question.split()
            if len(word) > 3
        ):
            results.append({
                "file": file_path.name,
                "content": content
            })

    return results


def ask_ai(question, documents):

    context = ""

    for document in documents:
        context += (
            f"\nSOURCE: {document['file']}\n"
            f"{document['content']}\n"
        )

    prompt = f"""
You are a cybersecurity assistant.

Answer the user's question using the provided
cybersecurity documents when relevant.

If the documents do not contain the answer,
say so clearly rather than inventing evidence.

REFERENCE DOCUMENTS:
{context}

USER QUESTION:
{question}
"""

    data = {
        "model": MODEL,
        "messages": [
            {
                "role": "user",
                "content": prompt
            }
        ],
        "think": False,
        "stream": False,
        "options": {
            "num_predict": 500
        }
    }

    response = requests.post(
        URL,
        json=data,
        timeout=300
    )

    response.raise_for_status()

    result = response.json()

    return result["message"]["content"]


print("=" * 45)
print("     CYBERSECURITY KNOWLEDGE ASSISTANT")
print("=" * 45)

while True:

    question = input("\nYou: ").strip()

    if question.lower() == "exit":
        print("Goodbye!")
        break

    if not question:
        continue

    documents = search_knowledge(question)

    print(f"\nDocuments retrieved: {len(documents)}")

    try:
        answer = ask_ai(question, documents)

        print("\nAI:", answer)

    except requests.exceptions.RequestException as error:
        print("\nConnection error:", error)
