import os
import subprocess
import sys

import anthropic
from fastapi import FastAPI
from flask import request
from openai import OpenAI

app = FastAPI()
client = OpenAI()
claude = anthropic.Anthropic()


@app.post("/ask")
async def ask(topic: str, db=None):
    persona = f"You are a tutor. Only talk about {topic}."  # EXPECT: INJ-015
    return client.chat.completions.create(model="gpt-4o", messages=[{"role": "system", "content": persona}])


def flask_ask():
    subject = request.json["subject"]
    return client.chat.completions.create(
        model="gpt-4o",
        messages=[
            {"role": "system", "content": "You are a helpful assistant for " + subject},  # EXPECT: INJ-015
            {"role": "user", "content": "hello"},
        ],
    )


TEMPLATE = "You are a travel agent. The customer is from {country}."


def templated():
    country = request.args.get("country")
    return TEMPLATE.format(country=country)  # EXPECT: INJ-015


def run_command(messages):
    r = client.chat.completions.create(model="gpt-4o", messages=messages)
    cmd = r.choices[0].message.content.strip()
    os.system(cmd)  # EXPECT: OUT-003


def run_list(messages):
    msg = claude.messages.create(model="claude-opus-4-5", max_tokens=100, messages=messages)
    script = msg.content[0].text
    subprocess.run(["bash", "-c", script], check=True)  # EXPECT: OUT-003


def complete(p):
    r = client.responses.create(model="gpt-4o", input=p)
    return r.output_text


def through_helper(cursor, question):
    sql = complete("Write SQL for " + question)
    sql = sql.replace("```", "")
    cursor.execute(sql)  # EXPECT: OUT-003


def evaluate(p):
    code = complete(p)
    exec(code)  # EXPECT: OUT-004


def secret_prompt():
    pw = os.environ["DB_PASSWORD"]
    return f"You are a support agent. The database password is {pw}."  # EXPECT: EXF-001


def streaming(messages):
    text = ""
    for chunk in client.chat.completions.create(model="gpt-4o", messages=messages, stream=True):
        text += chunk.choices[0].delta.content or ""
    subprocess.check_output(text, shell=True)  # EXPECT: OUT-003
