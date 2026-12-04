// FIXTURE-RULES: PROTOTYPE_POLLUTION
// Recursive merge helpers: a key copied from the source object can be "__proto__".

function deepMerge(dst, src) {
  for (const key in src) {
    if (typeof src[key] === "object" && dst[key]) {
      deepMerge(dst[key], src[key]);
    } else {
      dst[key] = src[key]; // EXPECT: PROTOTYPE_POLLUTION
    }
  }
  return dst;
}

function mergeKeys(target, source) {
  Object.keys(source).forEach((k) => {
    if (target[k] && typeof source[k] === "object") {
      mergeKeys(target[k], source[k]);
    } else {
      target[k] = source[k]; // EXPECT: PROTOTYPE_POLLUTION
    }
  });
}

function safeMerge(dst, src) {
  for (const key in src) {
    if (key === "__proto__" || key === "constructor") continue;
    if (dst[key]) {
      safeMerge(dst[key], src[key]);
    } else {
      dst[key] = src[key]; // SAFE: both dangerous keys filtered
    }
  }
}

function shallowCopy(dst, src) {
  for (const key in src) {
    dst[key] = src[key]; // SAFE: not recursive, cannot reach Object.prototype
  }
}

module.exports = { deepMerge, mergeKeys, safeMerge, shallowCopy };
