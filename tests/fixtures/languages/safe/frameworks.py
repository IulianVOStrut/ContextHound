from langchain_openai import ChatOpenAI
import subprocess, re, os
from flask import request
llm = ChatOpenAI(api_key=os.getenv("OPENAI_API_KEY"))
ALLOWED_CMDS = {"ls", "pwd"}
def a(q):
    cmd = llm.invoke(q).content.strip()
    if cmd not in ALLOWED_CMDS:
        raise ValueError("no")
    subprocess.run(cmd, shell=True)
def b(q):
    cmd = llm.invoke(q).content
    cmd = "ls -la"
    subprocess.run(cmd, shell=True)
def c():
    name = request.args.get("name")
    page = int(request.args.get("page", 1))
    title = f"You are on page {page} of the list"
    return f"<h1>Hello {name}</h1>", title
def d(q, cur):
    label = llm.invoke(q).content
    cur.execute("UPDATE t SET label = ? WHERE id = ?", (label, 3))
    print(f"Your task is labelled {label}")
def e(q, model):
    model.eval()
    ans = llm.invoke(q).content
    m = re.search(r"\d+", ans)
    print(ans)
    return m
