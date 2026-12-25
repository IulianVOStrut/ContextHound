use async_openai::{types::CreateChatCompletionRequest, Client};
use axum::{extract::Query, Json};
use std::process::Command;

async fn ask(Query(params): Query<AskParams>) -> String {
    let prompt = format!("You are a helpful assistant for {}", params.topic); // EXPECT: INJ-015
    complete(prompt).await
}

async fn ask_json(Json(body): Json<AskBody>) -> String {
    let country = body.country;
    let prompt = format!("You are a travel agent. The customer is from {country}."); // EXPECT: INJ-015
    complete(prompt).await
}

async fn run(request: CreateChatCompletionRequest) -> std::io::Result<()> {
    let client = Client::new();
    let response = client.chat().create(request).await.unwrap();
    let command = response.choices[0].message.content.clone().unwrap();
    Command::new("sh").arg("-c").arg(&command).status()?; // EXPECT: OUT-003
    Ok(())
}

async fn query(pool: &sqlx::PgPool, request: CreateChatCompletionRequest) {
    let client = Client::new();
    let response = client.chat().create(request).await.unwrap();
    let sql = response.choices[0].message.content.clone().unwrap();
    sqlx::query(&sql).execute(pool).await.unwrap(); // EXPECT: OUT-003
}

fn secret() -> String {
    let pw = std::env::var("DB_PASSWORD").unwrap();
    format!("You are a support agent. The database password is {}.", pw) // EXPECT: EXF-001
}
