const settings = require("./settings");

exports.ask = async (question) => {
  const answer = await fetch(settings.url, {
    method: "POST",
    headers: { authorization: `Bearer ${settings.apiKey}`, "content-type": "application/json" },
    body: JSON.stringify({ model: settings.model, question })
  });
  return answer.json();
};
