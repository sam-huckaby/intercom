/** Protocol 4 JSON encoding. JSON.stringify uses ECMAScript/JCS number encoding. */
export function canonical(value:unknown):string {
  if (value===null || typeof value==="boolean") return JSON.stringify(value);
  if (typeof value==="number" && Number.isFinite(value)) return JSON.stringify(value);
  if (typeof value==="string") {
    if (/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/u.test(value)) throw new Error("Invalid Unicode");
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return "["+value.map(canonical).join(",")+"]";
  if (typeof value==="object" && value && (Object.getPrototypeOf(value)===Object.prototype || Object.getPrototypeOf(value)===null)) {
    return "{"+Object.keys(value).sort().map(key => canonical(key)+":"+canonical((value as Record<string,unknown>)[key])).join(",")+"}";
  }
  throw new Error("Not canonical JSON");
}

/** Parse JSON without accepting duplicate keys (including escaped equivalents). */
export function strictJson(source:string):unknown {
  let i=0;
  const whitespace=() => { while (/[ \t\r\n]/.test(source[i] ?? "") && i<source.length) i++; };
  function string():string {
    const start=i++;
    while (i<source.length) {
      if (source[i]==="\\") { i+=2;continue; }
      if (source[i++]==='"') return JSON.parse(source.slice(start,i)) as string;
    }
    throw new Error("Invalid JSON string");
  }
  function value(depth=0):unknown {
    if (depth>32) throw new Error("JSON nesting limit");
    whitespace();
    if (source[i]==='"') return string();
    if (source[i]==="{") {
      i++;const keys=new Set<string>(),result:Record<string,unknown>={};whitespace();
      if (source[i]==="}") { i++;return result; }
      for (;;) {
        whitespace();if (source[i]!=='"') throw new Error("Expected key");
        const key=string();if (keys.has(key)) throw new Error("Duplicate JSON key");keys.add(key);
        whitespace();if (source[i++]!==":") throw new Error("Expected colon");
        Object.defineProperty(result,key,{ value:value(depth+1),enumerable:true,writable:true,configurable:true });
        whitespace();const end=source[i++];if (end==="}") return result;if (end!==",") throw new Error("Expected comma");
      }
    }
    if (source[i]==="[") {
      i++;const result:unknown[]=[];whitespace();if (source[i]==="]") { i++;return result; }
      for (;;) { result.push(value(depth+1));whitespace();const end=source[i++];if (end==="]") return result;if (end!==",") throw new Error("Expected comma"); }
    }
    const match=/^(?:true|false|null|-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?)/.exec(source.slice(i));
    if (!match) throw new Error("Invalid JSON");
    i+=match[0].length;return JSON.parse(match[0]);
  }
  const result=value();whitespace();if (i!==source.length) throw new Error("Trailing JSON");
  canonical(result);return result;
}
