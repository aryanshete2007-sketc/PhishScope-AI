const samples = {
  phish: ["security@paypa1-alerts.com", "Urgent! Your account is suspended. Verify your password at http://192.168.10.5/login"],
  safe: ["teacher@college.edu", "Reminder: the network security assignment is due next Monday."],
};
for (const [id, [sender, message]] of Object.entries(samples)) {
  document.getElementById(id).addEventListener("click", () => {
    document.getElementById("sender").value = sender;
    document.getElementById("email").value = message;
  });
}
