import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

const API_KEY = process.env.WEATHER_API_KEY;
if (!API_KEY) throw new Error("WEATHER_API_KEY is not set");

const server = new McpServer({ name: "weather", version: "1.0.0" });

server.tool("forecast", { city: String }, async ({ city }: { city: string }) => {
  const res = await fetch(`https://api.weather.example/v1/forecast?q=${encodeURIComponent(city)}&key=${API_KEY}`, {
    headers: { Authorization: `Bearer ${process.env.WEATHER_API_TOKEN}` }
  });
  return { content: [{ type: "text", text: JSON.stringify(await res.json()) }] };
});
