
import requests
import json
from pathlib import Path

URL = "http://localhost:11434/api/chat"
MODEL = "qwen3:8b"

MEMORY_FILE = Path("memory.json")

SYSTEM_PROMPT = """
You are a local AI cybersecurity assistant.

Your responsibilities:
- Explain cybersecurity concepts clearly.
- Help users learn networking, security and programming.
- Assist with defensive security analysis.
- Help analyse logs and identify potential threats.
- Explain your reasoning and distinguish facts from assumptions.

Safety rules:
- Only assist with authorized security testing.
- Never execute commands without explicit user approval.
- Do not claim to have performed actions you have not performed.
- Ask for clarification when a security request is ambiguous.
- Protect sensitive information.

Adapt explanations to the user's knowledge level.
"""

def load_memory():
    if MEMORY_FILE.exists():
        try:
            with open(MEMORY_FILE, "r", encoding="utf-8") as file:
                history = json.load(file)
                if isinstance(history, list):
                    return history
        except (json.JSONDecodeError, OSError):
            print("Could not load memory. Starting fresh.")

    return []


def save_memory(history):
    with open(MEMORY_FILE, "w", encoding="utf-8") as file:
        json.dump(history, file, indent=4)


messages = [
    {"role": "system", "content": SYSTEM_PROMPT}
]

messages.extend(load_memory())

print("=" * 45)
print("       LOCAL AI SECURITY ASSISTANT")
print("=" * 45)
print("Persistent memory enabled.")
print("Commands: /exit, /reset\n")

while True:
    user_input = input("You: ").strip()

    if not user_input:
        continue

    if user_input.lower() == "/exit":
        print("Goodbye!")
        break

    if user_input.lower() == "/reset":
        messages = [
            {"role": "system", "content": SYSTEM_PROMPT}
        ]
        save_memory([])
        print("Conversation memory cleared.\n")
        continue

    messages.append({
        "role": "user",
        "content": user_input
    })

    data = {
        "model": MODEL,
        "messages": messages,
        "think": False,
        "stream": False,
        "options": {
            "num_predict": 500
        }
    }

    try:
        print("\nThinking...")

        response = requests.post(
            URL,
            json=data,
            timeout=300
        )

        response.raise_for_status()

        result = response.json()
        answer = result["message"]["content"]

        messages.append({
            "role": "assistant",
            "content": answer
        })

        save_memory(messages[1:])

        print("\nAI:", answer, "\n")

    except requests.exceptions.RequestException as error:
        print("\nConnection error:", error)
        messages.pop()
