from ssh_server import start_ssh_server
from llm import LLM

if __name__ == "__main__":
    llm = LLM()  # uses the default small model set in llm.py
    start_ssh_server(llm)
