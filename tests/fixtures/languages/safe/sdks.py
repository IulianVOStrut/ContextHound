import ollama, subprocess, json
def ok(q):
    res = ollama.chat(model="llama3", messages=[{"role": "user", "content": q}])
    data = Answer.model_validate_json(res["message"]["content"])
    subprocess.run(["git", "checkout", data.branch])
    with open("x.txt", "w") as f:
        f.write(res["message"]["content"])
def ok2(q, session):
    res = ollama.chat(model="llama3", messages=[{"role": "user", "content": q}])
    session.add(Message(body=res["message"]["content"]))
    session.execute(select(Message).where(Message.body == res["message"]["content"]))
    subprocess.run(["bash", "deploy.sh"])
def ok3(request):
    uid = request.headers["X-User"]
    logger.warning("You are the user %s", uid)
    return {"message": f"Hello {uid}"}
def ok4(cmd, q):
    out = subprocess.run(cmd, shell=True, capture_output=True).stdout
    return ollama.generate(model="x", prompt=f"Summarize the output: {out}")
