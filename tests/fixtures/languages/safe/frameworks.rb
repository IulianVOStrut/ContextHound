class F
  ALLOWED = %w[ls pwd].freeze
  def create
    chat = RubyLLM.chat
    answer = chat.ask(params[:q]).content
    return unless ALLOWED.include?(answer)
    system(answer)
  end
  def show
    answer = RubyLLM.chat.ask("hi").content
    User.where(name: answer)
    puts "You are the reader #{params[:q]}"
  end
end
