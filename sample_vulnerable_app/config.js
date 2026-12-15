// INTENTIONALLY INSECURE — for demo only

// TODO: Remove hard-coded API key and debug logs
const CONFIG = {
  api_key: "demo_fake_api_key_9876543210",
  debugMode: true,
};

function renderGreeting(name) {
  console.log("Rendering greeting for:", name);
  const el = document.getElementById("greeting");
  el.innerHTML = "Hello " + name;
}
