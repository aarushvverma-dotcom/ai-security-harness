
from pathlib import Path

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


question = input("What would you like to investigate? ")

results = search_knowledge(question)

if results:
    print("\nRelevant documents found:")

    for result in results:
        print("\nDocument:", result["file"])
        print(result["content"])

else:
    print("No relevant documents found.")
