from google import genai
import ollama, boto3, json, subprocess
from django.db import connection
from pydantic import BaseModel
gclient = genai.Client()
def view(request):
    team = request.POST["team"]
    resp = gclient.models.generate_content(
        model="gemini-2.5-pro",
        contents="hi",
        config={"system_instruction": f"You are the {team} mascot"},  # EXPECT: INJ-015
    )
    with connection.cursor() as cursor:
        cursor.execute(resp.text)  # EXPECT: OUT-003
def local(q):
    res = ollama.chat(model="llama3", messages=[{"role": "user", "content": q}])
    command = res["message"]["content"]
    subprocess.call(f"bash -c '{command}'", shell=True)  # EXPECT: OUT-003
def tools(client, messages):
    r = client.chat.completions.create(model="x", messages=messages, tools=[])
    for call in r.choices[0].message.tool_calls:
        args = json.loads(call.function.arguments)
        subprocess.run(args["command"], shell=True)  # EXPECT: OUT-003
async def aio(client, q):
    r = await client.messages.create(model="claude", messages=[{"role": "user", "content": q}])
    proc = await asyncio.create_subprocess_shell(r.content[0].text)  # EXPECT: OUT-003
    return proc
class Body(BaseModel):
    role: str
@router.post("/v1")
async def v1(body: Body):
    messages = [{"role": "system", "content": "Act as a " + body.role}]  # EXPECT: INJ-015
    return messages
