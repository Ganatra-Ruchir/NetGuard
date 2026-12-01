'use strict';
const $=id=>document.getElementById(id);
const ns='http://www.w3.org/2000/svg';
let nodes=[];
function shape(tag,attrs){const el=document.createElementNS(ns,tag);for(const [k,v] of Object.entries(attrs))el.setAttribute(k,String(v));$('graph').append(el);return el;}
function draw(){ $('graph').replaceChildren(); if(!nodes.length)return;
for(const r of [70,130,190,245])shape('circle',{cx:400,cy:275,r,fill:'none',stroke:'#294554','stroke-dasharray':'3 7'});
nodes.forEach((n,i)=>{const a=i*2.399963,r=70+Math.sqrt(i/nodes.length)*170,x=400+Math.cos(a)*r,y=275+Math.sin(a)*r,active=i===Number($('device').value);shape('line',{x1:400,y1:275,x2:x,y2:y,stroke:active?'#f4c36a':'#28566b','stroke-width':active?2:1});shape('circle',{cx:x,cy:y,r:active?7:4,fill:active?'#f4c36a':'#42cbd0'});});shape('circle',{cx:400,cy:275,r:16,fill:'#42cbd0'});}
function inspect(){const n=nodes[Number($('device').value)];$('address').textContent=n?.address??'Unknown';$('bytes').textContent=n?String(n.bytes)+' (synthetic)':'Unknown';$('encryption').textContent=n?'Simulated TLS; not verified':'Unknown';draw();}
function reset(){nodes=[];$('device').replaceChildren(new Option('No observations',''));$('device').disabled=true;$('state').textContent='Offline';$('notice').textContent='No live data available. No sensor connected.';inspect();}
$('demo').addEventListener('click',()=>{nodes=Array.from({length:48},(_,i)=>({address:'192.0.2.'+(i+1),bytes:1024*(i+1)}));$('device').replaceChildren(...nodes.map((n,i)=>new Option('Lab device '+(i+1),String(i))));$('device').disabled=false;$('state').textContent='Synthetic lab';$('notice').textContent='Synthetic examples only. No real traffic or measured coverage.';inspect();});
$('clear').addEventListener('click',reset);$('device').addEventListener('change',inspect);reset();
