require "openai"

class Service
  def initialize
    @client = OpenAI::Client.new(access_token: ENV["OPENAI_API_KEY"])
  end

  def ask
    topic = params[:topic]
    persona = "You are a helpful assistant for #{topic}"
    @client.chat(parameters: { model: "gpt-4o", messages: [{ role: "system", content: persona }] })
  end

  def complete(messages)
    r = @client.chat(parameters: { model: "gpt-4o", messages: messages })
    r.dig("choices", 0, "message", "content")
  end

  def run(messages)
    r = @client.chat(parameters: { messages: messages })
    command = r.dig("choices", 0, "message", "content")
    system(command)
  end

  def backticks(messages)
    script = complete(messages).strip
    `#{script}`
  end

  def query(messages)
    sql = complete(messages)
    ActiveRecord::Base.connection.execute(sql)
  end

  def evaluate(messages)
    code = complete(messages)
    eval code
  end

  def secret
    pw = ENV.fetch("DB_PASSWORD")
    "You are a support agent. The database password is #{pw}."
  end
end
