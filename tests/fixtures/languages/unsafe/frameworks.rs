use rig::providers::openai;
async fn handler(State(s): State<App>, Json(payload): Json<Payload>) -> String {
    let preamble = format!("You are a guide for {}. Be brief.", payload.city); // EXPECT: INJ-015
    let agent = s.client.agent("gpt-4o").preamble(&preamble).build();
    let response = agent.prompt("hi").await.unwrap();
    let out = Command::new("bash").args(["-c", &response]).output().unwrap(); // EXPECT: OUT-003
    let rows = conn.execute(&response, []).unwrap(); // EXPECT: OUT-003
    String::new()
}
