export const timingSpecs=[
  {key:'ttfbMs',title:'Time to first byte',good:800,poor:1800,unit:'ms',meaning:'How quickly the server starts responding.',fix:'Check origin latency, redirects, caching and server processing.',source:'web.dev'},
  {key:'domReadyMs',title:'DOM ready',good:1500,poor:3000,unit:'ms',meaning:'How quickly the initial document is parsed and ready for scripts.',fix:'Reduce render-blocking resources and expensive initialization.',source:'LexBench screening target'},
  {key:'fcpMs',title:'First contentful paint',good:1800,poor:3000,unit:'ms',meaning:'When the first visible text or image appears.',fix:'Optimize critical rendering resources and server response.',source:'web.dev'},
  {key:'lcpMs',title:'Largest contentful paint',good:2500,poor:4000,unit:'ms',meaning:'When the largest visible content element appears during the observation.',fix:'Prioritize the main content image, fonts and critical resources.',source:'web.dev'},
  {key:'cls',title:'Cumulative layout shift',good:0.1,poor:0.25,unit:'',meaning:'How much visible content shifts unexpectedly during the observation.',fix:'Reserve image and embed dimensions; avoid inserting content above existing elements.',source:'web.dev'},
  {key:'loadMs',title:'Page load event',good:3000,poor:5000,unit:'ms',meaning:'When the browser finishes the initial load event.',fix:'Reduce large and unnecessary initial assets.',source:'LexBench screening target'}
];
export function rate(value,spec){
  if(!Number.isFinite(value)||value<0||(spec.unit==='ms'&&value===0))return {label:'Unavailable',state:'limited',display:'—'};
  return {label:value<=spec.good?'Good':value<=spec.poor?'Needs improvement':'Poor',state:value<=spec.good?'pass':value<=spec.poor?'review':'issue',display:spec.unit==='ms'?Math.round(value)+' ms':String(Math.round(value*1000)/1000)};
}
export function timingResults(d,expanded){const p=expanded?.perf||{};return timingSpecs.map(spec=>({...spec,value:spec.key in p?p[spec.key]:d[spec.key],...rate(spec.key in p?p[spec.key]:d[spec.key],spec)}));}
