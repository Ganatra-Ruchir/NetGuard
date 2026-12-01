import test from 'node:test';
import assert from 'node:assert/strict';
import {summarize} from './metrics.mjs';
test('sum counters',()=>{const r=summarize([{bytes:100,packets:4,failures:1},{bytes:50,packets:2,failures:0}]);assert.equal(r.bytes,150);assert.equal(r.packets,6);assert.equal(r.failureRate,1/6);assert.equal(r.coverage,null);});
test('empty is unknown',()=>assert.equal(summarize([]).failureRate,null));
test('reject private fields',()=>assert.throws(()=>summarize([{bytes:1,packets:1,failures:0,payload:'secret'}])));
test('reject invalid counters',()=>{for(const s of [{bytes:-1,packets:1,failures:0},{bytes:1,packets:1,failures:2},{bytes:1.5,packets:1,failures:0}])assert.throws(()=>summarize([s]));});
