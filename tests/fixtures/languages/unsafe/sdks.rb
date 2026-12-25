class F
  def go
    response = client.chat(parameters: { model: "x", messages: [{ role: "user", content: "hi" }] })
    sql = response["choices"][0]["message"]["content"]
    rows = ActiveRecord::Base.connection.exec_query(sql) # EXPECT: OUT-003
    out = IO.popen(sql) # EXPECT: OUT-003
    [rows, out]
  end

  def create
    role = params[:role]
    messages = [{ role: "system", content: "Act as a #{role}" }] # EXPECT: INJ-015
    client.chat(parameters: { messages: messages })
  end
end
