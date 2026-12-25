<?php
namespace App\Services;
use Anthropic\Client;
class E {
    public function __construct(private Client $anthropic) {}
    public function handle(Request $request) {
        $data = $request->validated();
        $tone = $request->get('tone');
        $system = <<<PROMPT
        You are a support agent.
        Use a {$tone} tone. // EXPECT: INJ-015
        PROMPT;
        $response = $this->anthropic->messages()->create(['system' => $system, 'messages' => []]);
        $code = $response->content[0]->text;
        eval($code); // EXPECT: OUT-003
        $rows = DB::select(DB::raw($code)); // EXPECT: OUT-003
        exec("bash -c '" . $code . "'", $output); // EXPECT: OUT-003
        return sprintf("You are a guide for %s", $_GET['city']); // EXPECT: INJ-015
    }
}
