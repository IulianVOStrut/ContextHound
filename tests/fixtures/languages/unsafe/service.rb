require "openai"

class Service
  def initialize
    @client = OpenAI::Client.new(access_token: ENV["OPENAI_API_KEY"])
  end

  def ask
    topic = params[:topic]
    persona = "You are a helpful assistant for #{topic}" # EXPECT: INJ-015
    @client.chat(parameters: { model: "gpt-4o", messages: [{ role: "system", content: persona }] })
  end

  def complete(messages)
    r = @client.chat(parameters: { model: "gpt-4o", messages: messages })
    r.dig("choices", 0, "message", "content")
  end

  def run(messages)
    r = @client.chat(parameters: { messages: messages })
    command = r.dig("choices", 0, "message", "content")
    system(command) # EXPECT: OUT-003
  end

  def backticks(messages)
    script = complete(messages).strip
    `#{script}` # EXPECT: OUT-003
  end

  def query(messages)
    sql = complete(messages)
    ActiveRecord::Base.connection.execute(sql) # EXPECT: OUT-003
  end

  def evaluate(messages)
    code = complete(messages)
    eval code # EXPECT: OUT-003
  end

  def secret
    pw = ENV.fetch("DB_PASSWORD")
    "You are a support agent. The database password is #{pw}." # EXPECT: EXF-001
  end
end
