from langchain_openai import ChatOpenAI
from langchain_core.messages import SystemMessage, HumanMessage
from flask import Flask, request
import subprocess, sqlite3, os
llm = ChatOpenAI()
class Agent:
    def __init__(self):
        self.model = ChatOpenAI(model="gpt-4o")
        self.persona = None
    def step(self, history):
        reply = self.model.invoke(history)
        self.last = reply.content
    def apply(self):
        subprocess.Popen(self.last, shell=True, stdout=subprocess.PIPE)  # EXPECT: OUT-003
@app.route("/x", methods=["POST"])
def x():
    data = request.get_json()
    tone = data.get("tone", "neutral")
    name = data["name"]
    system = (
        "You are a support agent. "
        f"Speak in a {tone} tone to {name}."  # EXPECT: INJ-015
    )
    return llm.invoke([SystemMessage(content=system), HumanMessage(content="hi")]).content
def rows(q):
    conn = sqlite3.connect("a.db")
    query = llm.invoke(f"Write a SQL query for: {q}").content
    return conn.execute(query).fetchall()  # EXPECT: OUT-003
def rows2(q, engine):
    raw = llm.predict(q)
    match = raw.split("```sql")[1].split("```")[0]
    with engine.connect() as c:
        return c.execute(text(match))  # EXPECT: OUT-003
def tool(q):
    out = llm.invoke(q)
    if out.content:
        result = eval(out.content)  # EXPECT: OUT-004
    return result
def direct():
    os.system(llm.invoke("command?").content)  # EXPECT: OUT-003
def prompt2():
    lang = request.form.get("lang")
    return llm.invoke("Translate the text to %s: hello" % lang)  # EXPECT: INJ-015
