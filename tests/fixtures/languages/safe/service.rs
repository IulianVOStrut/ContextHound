use async_openai::{types::CreateChatCompletionRequest, Client};
use axum::extract::Query;
use std::process::Command;

struct Holder<'a> { name: &'a str }

async fn ask(Query(params): Query<AskParams>) -> String {
    tracing::info!("you are being asked {}", params.question);
    let messages = vec![
        ChatMessage { role: "system".into(), content: "You are a helpful assistant.".into() },
        ChatMessage { role: "user".into(), content: params.question },
    ];
    complete(messages).await
}

async fn save(pool: &sqlx::PgPool, request: CreateChatCompletionRequest) {
    let client = Client::new();
    let response = client.chat().create(request).await.unwrap();
    let answer = response.choices[0].message.content.clone().unwrap();
    sqlx::query("INSERT INTO answers (body) VALUES ($1)").bind(&answer).execute(pool).await.unwrap();
    Command::new("notify-send").arg(&answer).status().unwrap();
}

fn fixed(command: &str) {
    Command::new("sh").arg("-c").arg(command).status().unwrap();
}
