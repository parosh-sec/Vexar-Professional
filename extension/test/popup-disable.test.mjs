import test from "node:test";
import assert from "node:assert/strict";

test("disabling routing discards an invalid port draft and clears the applied proxy", async () => {
  const elements = new Map();
  const saved = {enabled:true,host:"127.0.0.1",port:8080,includeLocalhost:false,bypass:[]};
  let persisted = saved;
  let cleared = 0;
  globalThis.document = { getElementById(id) {
    if (!elements.has(id)) elements.set(id, {
      classList:{toggle(){}}, addEventListener(event, handler){this[event]=handler;},
    });
    return elements.get(id);
  }};
  globalThis.chrome = {
    commands:{getAll:async()=>[]},
    action:{setIcon:async()=>{},setBadgeBackgroundColor:async()=>{},setBadgeText:async()=>{},setTitle:async()=>{}},
    proxy:{settings:{get:async()=>({levelOfControl:"controllable_by_this_extension"}),clear:async()=>{cleared++}}},
    storage:{local:{get:async()=>({settings:persisted}),set:async data=>{persisted=data.settings}}},
  };
  globalThis.fetch=async()=>({ok:true,json:async()=>({proxied:false})});
  globalThis.setInterval=()=>0;
  await import("../popup.js");
  await new Promise(resolve=>setImmediate(resolve));
  elements.get("port").value="invalid";
  elements.get("port").change();
  await new Promise(resolve=>setImmediate(resolve));
  elements.get("enabled").checked=false;
  elements.get("enabled").change();
  await new Promise(resolve=>setImmediate(resolve));
  assert.equal(cleared,1);
  assert.equal(persisted.enabled,false);
  assert.equal(persisted.port,8080);
  assert.equal(elements.get("enabled").checked,false);
});
