<?php
use OpenAI\Laravel\Facades\OpenAI;
Route::post('/x', function (Request $request) {
    $job = $request->job;
    $genre = request('genre');
    $result = OpenAI::chat()->create([
        'model' => 'gpt-4o',
        'messages' => [
            ['role' => 'system', 'content' => 'You are a novelist who writes ' . $genre], // EXPECT: INJ-015
        ],
    ]);
    $sql = $result->choices[0]->message->content;
    $stmt = $pdo->prepare($sql); // EXPECT: OUT-003
    $out = `sh -c "$sql"`; // EXPECT: OUT-003
});
