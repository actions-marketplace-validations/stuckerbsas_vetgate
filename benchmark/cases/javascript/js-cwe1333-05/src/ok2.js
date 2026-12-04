const EVIL = /^(a+)+$/;
const sample = 'aaaaaaaaaaaaaaaaaaaaaaaaa!';
console.log(EVIL.test(sample));
