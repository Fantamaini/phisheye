const bcrypt = require('bcryptjs');

const password = process.argv[2];
if (!password) {
  console.log('Usage: node generateHash.js <your-password>');
  process.exit(1);
}

bcrypt.genSalt(12).then(salt => {
  return bcrypt.hash(password, salt);
}).then(hash => {
  console.log('Password:', password);
  console.log('Hash:', hash);
  console.log('\nCopiez ce hash dans votre schema.sql');
});
