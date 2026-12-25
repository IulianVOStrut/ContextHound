import com.anthropic.client.AnthropicClient;
@Path("/c")
public class C {
    @POST
    public Response ask(@QueryParam("job") final String job, HttpServletRequest req) {
        StringBuilder sb = new StringBuilder();
        sb.append("You are a recruiter for the role of ").append(job); // EXPECT: INJ-015
        Message message = client.messages().create(MessageCreateParams.builder().system(sb.toString()).build());
        String text = message.content().get(0).text().get().text();
        try (PreparedStatement ps = connection.prepareStatement(text)) { // EXPECT: OUT-003
            ps.executeQuery();
        }
        List<String> cmd = List.of("bash", "-c", text);
        new ProcessBuilder(cmd).start(); // EXPECT: OUT-003
        return null;
    }
}
