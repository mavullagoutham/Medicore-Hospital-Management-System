const bcrypt = require("bcryptjs");

console.log("=================================");
console.log("MediCore Password Hash Generator");
console.log("=================================");

console.log("Admin:");
console.log(bcrypt.hashSync("1234", 10));

console.log("\nPatient:");
console.log(bcrypt.hashSync("patient", 10));

console.log("\nDoctor:");
console.log(bcrypt.hashSync("doctor", 10));