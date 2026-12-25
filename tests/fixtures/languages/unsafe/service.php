<?php

use Illuminate\Http\Request;

$client = OpenAI::client(getenv('OPENAI_API_KEY'));

$topic = $_POST['topic'];
$persona = "You are a helpful assistant for $topic"; // EXPECT: INJ-015

class AskController
{
    public function ask(Request $request)
    {
        $country = $request->input('country');
        $system = 'You are a travel agent. The customer is from ' . $country; // EXPECT: INJ-015
        return $this->complete($system);
    }

    private function complete(string $p): string
    {
        $r = $this->client->chat()->create(['model' => 'gpt-4o', 'messages' => [['role' => 'user', 'content' => $p]]]);
        return $r->choices[0]->message->content;
    }

    public function run(string $p): void
    {
        $command = trim($this->complete($p));
        shell_exec($command); // EXPECT: OUT-003
    }

    public function query(PDO $pdo, string $p): void
    {
        $sql = $this->complete($p);
        $pdo->query($sql); // EXPECT: OUT-003
    }

    public function laravel(string $p)
    {
        $result = OpenAI::chat()->create(['model' => 'gpt-4o', 'messages' => []]);
        return DB::select($result->choices[0]->message->content); // EXPECT: OUT-003
    }

    public function secret(): string
    {
        $pw = env('DB_PASSWORD');
        return "You are a support agent. The database password is {$pw}."; // EXPECT: EXF-001
    }
}
