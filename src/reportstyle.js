// SPDX-License-Identifier: AGPL-3.0-only
// Styles are inlined in a standalone, script-free document by both exporters.
'use strict';
(() => {
  const base = `
* { box-sizing: border-box; print-color-adjust: exact }
body {
  max-width: 1180px; margin: auto; padding: clamp(12px, 2.5vw, 32px);
  font: 15px/1.5 "Segoe UI", Arial, sans-serif;
  color: var(--ink); background: var(--bg); font-variant-numeric: tabular-nums;
}
header, .bar, .readout, .controls, .key, .breakdowns, footer { display: flex; align-items: center; flex-wrap: wrap; gap: 12px }
header, .bar, footer { justify-content: space-between }
header { padding-bottom: 15px; border-bottom: 1px solid var(--line) }
.brand { font-size: 19px; font-weight: 700; letter-spacing: -.7px }
.brand span { color: var(--allowed) }
.brand small { margin-left: 6px; font-weight: 400; font-size: 12px; letter-spacing: 0 }
h1, h2, p { margin: 0 }
h1 { font-size: clamp(24px, 3vw, 32px); line-height: 1.18; letter-spacing: -.7px }
h2 { font-size: 17px; line-height: 1.25; letter-spacing: -.3px }
p, small, th, footer { color: var(--dim); font-size: 13px }
.summary { padding: 22px 0 }
.summary p { margin-top: 8px; max-width: 100ch }
.metrics { display: grid; grid-template-columns: repeat(5, minmax(0, 1fr)); gap: 12px }
.metrics div {
  padding: 12px 15px; border-top: 3px solid var(--tone); background: var(--panel);
  border-radius: 8px; color: var(--dim); font-size: 13px; font-weight: 500;
}
strong { display: block; font-size: clamp(22px, 2.6vw, 32px); line-height: 1.2; margin-top: 5px; color: var(--ink); overflow-wrap: anywhere }
section { margin-top: 18px; border: 1px solid var(--line); padding: 18px; background: var(--panel); border-radius: 10px; break-inside: avoid }
.locations { display: grid; grid-template-columns: minmax(0, 2.6fr) minmax(205px, 1fr); align-items: center; gap: 22px; margin: 15px 0 }
svg { display: block; width: 100%; height: auto; border-radius: 6px }
table { width: 100%; border-collapse: collapse; text-align: left; font-size: 14px }
td, th { padding: 5px 1px; border-bottom: 1px solid var(--line); overflow-wrap: anywhere }
td:last-child, th:last-child { text-align: right; padding-left: 10px }
th { font-weight: 500 }
.key { color: var(--dim); font-size: 12px }
.key span::before { content: ""; display: inline-block; background: var(--tone); width: 10px; height: 10px; margin-right: 6px; border-radius: 2px }
figure { margin: 16px 0 8px; display: flex; gap: 2px; height: 148px; border-bottom: 1px solid var(--line) }
figure div { display: flex; flex: 1; flex-direction: column-reverse }
.breakdowns { align-items: stretch }
.breakdowns section { flex: 1 1 190px; min-width: 0 }
.breakdowns table { margin-top: 10px }
footer { margin-top: 24px; padding-top: 12px; border-top: 1px solid var(--line) }
@media (max-width: 810px) {
  .locations { grid-template-columns: 1fr }
  .metrics { grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 8px }
}
@media (max-width: 560px) {
  .metrics { grid-template-columns: repeat(2, minmax(0, 1fr)) }
  .metrics div { padding: 10px }
  .metrics div:last-child { grid-column: span 2 }
  .bar { gap: 6px }
  section { padding: 13px }
  .key { gap: 7px; font-size: 11px }
  .key span::before { margin-right: 3px }
  figure { gap: 1px }
}
@media print {
  body { padding: 0 }
  .controls { display: none }
  header, .summary, .metrics { break-inside: avoid }
  .locations { grid-template-columns: 1.9fr 1fr }
  .metrics { grid-template-columns: repeat(5, minmax(0, 1fr)) }
  .metrics div { padding: 6px }
  strong { font-size: 19px }
  section { padding: 10px }
}`;

  const standard = `
body {
  color-scheme: dark; --bg: #131516; --panel: #202324; --ink: #f2f4f3; --dim: #b1bcba; --line: #383e3d;
  --records: #c2cecc; --blocked: #ffac50; --allowed: #71d578; --observed: #b69be9; --sources: #b69be9;
}
body:has(#day:checked) {
  color-scheme: light; --bg: #eff1ef; --panel: white; --ink: #191e1e; --dim: #556160; --line: #d7ddda;
  --records: #506663; --blocked: #a64e07; --allowed: #207235; --observed: #7354a4; --sources: #7354a4;
  --sea: #f1f4f2; --land: #ccd6cf; --map-dot: #c26208; --map-edge: #7d3700;
}
.controls { padding: 0; gap: 3px; border: 1px solid var(--line); border-radius: 9px; margin: 0; background: var(--panel) }
.controls label { display: flex; align-items: center; gap: 6px; padding: 9px; cursor: pointer; font-size: 13px }
.controls label:has(:checked) { color: var(--allowed); font-weight: 650 }
.controls input { accent-color: var(--allowed); margin: 0 }
@media print {
  body, body:has(#day:checked) { --bg: white; --ink: #151915; --panel: white; --dim: #454d49; --line: #cdd5d0; --allowed: #237837; --blocked: #b85a09 }
}`;

  const lcars = `
body {
  color-scheme: dark; --bg: #000; --panel: #000; --ink: #ffcc99; --dim: #d4b8dd; --line: #48384f;
  --records: #ffb346; --blocked: #ff7766; --allowed: #9999ff; --observed: #cc99cc; --sources: #ffcc99;
  --rail: clamp(78px, 10vw, 116px); --gutter: clamp(14px, 2vw, 24px);
  --display: "Arial Narrow", "Liberation Sans Narrow", "Roboto Condensed", Impact, sans-serif;
}
header, .summary, main, footer { margin-left: calc(var(--rail) + var(--gutter)) }
header { border: 0; padding: 0; min-height: 58px }
.brand { color: var(--ink); font-family: var(--display); text-transform: uppercase; letter-spacing: .02em }
.edition { color: #ff9f13; font: bold clamp(26px, 3.6vw, 44px)/1 var(--display); text-transform: uppercase; letter-spacing: -1px }
.console { position: relative; padding-top: 4px }
.console::before { content: ""; position: absolute; inset: 0 auto 0 0; width: var(--rail); background: linear-gradient(#cc99cc 0 42%, black 42% calc(42% + 4px), #9999ff calc(42% + 4px)); border-bottom-left-radius: 55px }
.console::after, .deck::before {
  content: ""; height: 9px; display: block; margin-left: calc(var(--rail) - 1px);
  background: linear-gradient(90deg, #9999ff 0 37%, black 37% 37.5%, #ff9f13 37.5% 41%, black 41% 41.5%, #cc99cc 41.5% 96%, black 96% 96.5%, #ff9970 96.5%);
}
.summary { margin-left: var(--rail); padding: 6px 0 18px var(--gutter); box-shadow: -23px 0 #9999ff; border-bottom-left-radius: 23px; background: black }
h1, h2, th, .readout, .rail, .metrics div { font-family: var(--display); text-transform: uppercase; font-weight: 700 }
h1 { font-size: clamp(20px, 2.6vw, 29px); color: var(--ink) }
.readout { gap: 6px; color: black; font-size: 14px }
.readout span { background: #9999ff; border-radius: 30px; padding: 5px 18px; text-align: right }
.readout span+span { background: #ff9970 }
.summary p { color: var(--dim) }
.deck { position: relative; margin-top: 5px }
.deck::before { background: linear-gradient(90deg, #cd6969 37%, black 37% 37.5%, #ffcc99 37.5% 41%, black 41% 41.5%, #cc99cc 41.5% 96%, black 96% 96.5%, #ff9f13 96.5%) }
.rail { position: absolute; inset: 0 auto 0 0; width: var(--rail); display: flex; flex-direction: column; border-radius: 55px 0 0 26px; overflow: hidden; gap: 4px; background: black }
.rail a, .rail i { background: #cd6969; color: black; padding: 0 11px 8px 0; display: flex; justify-content: flex-end; align-items: end; min-height: 76px; text-decoration: none }
.rail a:nth-child(2) { background: #ff9f13; min-height: 45px }
.rail a:nth-child(3) { background: #ff9970; min-height: 110px }
.rail a:nth-child(4) { background: #9999ff }
.rail a:hover { background: #ffcc99 }
.rail a:focus-visible { outline: 3px dashed black; outline-offset: -6px }
.rail i { flex: 1; background: linear-gradient(to bottom, #cc99cc 0 40%, black 40% calc(40% + 4px), #9999ff calc(40% + 4px) 85%, black 85% calc(85% + 4px), #ff9f13 calc(85% + 4px)) }
main { margin-left: var(--rail); padding: 18px 0 0 var(--gutter); border-radius: 25px 0 0 0; box-shadow: -24px 0 #cd6969; background: black }
.metrics { gap: 6px }
.metrics div { padding: 10px 12px; background: var(--tone); border: none; color: #000; font-size: 14px; border-radius: 2px; text-align: right }
.metrics div:first-child { border-radius: 50px 2px 2px 50px }
.metrics div:last-child { border-radius: 2px 50px 50px 2px; padding-right: 24px }
strong { color: #000; font-weight: 800; margin-top: 0 }
section { border: none; padding: 4px 0; margin-top: 22px }
h2 { color: #ff9f13; font-size: 21px }
.breakdowns h2 { border-top: 7px solid #9999ff; padding: 12px 0 0 4px; border-radius: 15px 0 0 0 }
.breakdowns section:nth-child(2) h2 { border-color: #ff9970 }
.breakdowns section:nth-child(3) h2 { border-color: #cc99cc }
.locations { gap: 22px }
.scope { position: relative; padding: 0 18px }
.scope::before, .scope::after {
  content: ""; position: absolute; inset: 2% auto 2% 0; width: 13px;
  background: repeating-linear-gradient(#ff9970 0 25px, black 25px 28px, #ff9f13 28px 44px, black 44px 46px);
  border-radius: 13px 0 0 13px; clip-path: polygon(0 0,100% 0,100% 7%,52% 7%,52% 93%,100% 93%,100% 100%,0 100%);
}
.scope::after { left: auto; right: 0; transform: scaleX(-1) }
th { color: #9999ff }
td:last-child { color: #ffb346; font-weight: 700 }
footer { padding: 18px 0 8px; border-top: 8px solid #cc99cc; color: #ffcc99 }
@media (max-width: 860px) {
  body { --rail: 24px; --gutter: 12px }
  .summary, main { box-shadow: none }
  .console::before { border-bottom-left-radius: 15px }
  .rail { border-radius: 15px 0 0 15px }
  .rail a { display: none }
  .rail i { background: linear-gradient(#cd6969 0 18%, black 18% calc(18% + 4px), #ff9f13 calc(18% + 4px) 44%, black 44% calc(44% + 4px), #9999ff calc(44% + 4px)) }
  .metrics div { font-size: 12px; border-radius: 8px !important; padding: 8px !important }
  .bar { gap: 8px }
  .readout span { padding: 3px 12px }
}
@media (max-width: 540px) {
  body { --rail: 13px; --gutter: 9px }
  .brand { font-size: 15px }
  .edition { font-size: 20px; letter-spacing: 0 }
  .summary { padding-top: 14px }
  .summary p { font-size: 12px }
  h2 { font-size: 18px }
  .scope { padding-inline: 8px }
}
@media print {
  .rail { display: none }
  body { --rail: 0px; --gutter: 0px }
  main, .summary { box-shadow: none }
}`;
  function reportStyle(alpha) { return base + (alpha ? lcars : standard); }
  if (typeof module !== 'undefined') module.exports = reportStyle;
  else globalThis.TSRReportStyle = reportStyle;
})();
