/* Copies the source-of-truth logic modules into the deployable public/ dir. */
'use strict';
const fs = require('fs'), path = require('path');
const root = path.join(__dirname, '..');
['jwt-core.js', 'inspect.js', 'samples.js'].forEach((f) => {
  fs.copyFileSync(path.join(root, 'src', f), path.join(root, 'public', f));
  console.log('synced', f);
});
console.log('build: public/ is up to date');
