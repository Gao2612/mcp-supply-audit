const { env } = process;

module.exports = {
  url: env.ASK_URL || "https://api.ask.example/v1",
  apiKey: env.ASK_API_KEY,
  model: env.ASK_MODEL || "small"
};
