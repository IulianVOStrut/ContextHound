class F < ApplicationController
  def create
    tone = params.require(:chat).permit(:tone)[:tone]
    chat = RubyLLM.chat
    prompt = <<~PROMPT
      You are a support agent.
      Use a #{tone} tone. # EXPECT: INJ-015
    PROMPT
    response = chat.ask(prompt)
    %x(#{response.content}) # EXPECT: OUT-003
    User.find_by_sql(response.content) # EXPECT: OUT-003
  end

  def sh(client)
    message = client.messages.create(model: "claude", messages: [])
    code = message.content.first.text
    Open3.capture3("bash", "-c", code) # EXPECT: OUT-003
    @cmd = code
  end
end
