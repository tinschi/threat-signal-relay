// SPDX-License-Identifier: AGPL-3.0-only
// A static illustration. Coastlines come from the offline workspace. All links are fictional.
'use strict';
(() => {
  const c = document.getElementById('earth').getContext('2d');
  const pi = Math.PI, rad = pi / 180, radius = 207, tilt = 22 * rad;
  c.scale(2, 2);
  c.translate(349, 280);
  let seed = 1342;
  const rand = () => (seed = seed * 16807 % 2147483647) / 2147483647;
  const dot = (x, y, r, color) => {
    c.fillStyle = color;
    c.beginPath(); c.arc(x, y, r, 0, pi * 2); c.fill();
  };
  const bloom = (x, y, r, color) => {
    const grad = c.createRadialGradient(x, y, 0, x, y, r);
    grad.addColorStop(0, color); grad.addColorStop(1, color.slice(0,7) + '00');
    dot(x, y, r, grad);
  };
  function ring(x, y, a, b, angle, color, width = 1) {
    c.strokeStyle = color; c.lineWidth = width;
    c.beginPath(); c.ellipse(x,y,a,b,angle,0,2*pi); c.stroke();
  }
  for (let n = 0; n < 780; n++) {
    const x = rand()*630-315, y = rand()*530-265;
    const distance = Math.hypot(x, y*1.14);
    c.globalAlpha = Math.min(1, Math.max(0, (316-distance)/48)) * rand();
    dot(x,y,rand()*.95,'#79dabf');
  }
  c.globalAlpha = 1;
  ring(0,0,247,247,0,'#36618355');
  ring(0,0,219,219,0,'#378fa969');
  c.setLineDash([2,6]);
  ring(0,0,264,264,0,'#3f7ea889');
  c.setLineDash([]);
  for (let i=0; i<120; i++) {
    c.rotate(pi/60);
    c.fillStyle = i%5 === 0 ? '#529cb895' : '#529cb843';
    c.fillRect(240,0,i%5 === 0 ? 8 : 3,1);
  }
  ring(0,0,311,121,-.46,'#3b96aa70');
  ring(0,0,300,142,.35,'#4084be50');
  bloom(54,-46,269,'#0cbdcd52');
  bloom(-70,24,235,'#245dff53');

  const ocean = c.createRadialGradient(62,-77,14,0,0,radius);
  for (const [stop, color] of [[0,'#0b394a'],[.46,'#082337'],[.86,'#08172d'],[.965,'#0b2a46'],[1,'#195570']])
    ocean.addColorStop(stop,color);
  dot(0,0,radius,ocean);
  function point(lon,lat) {
    const lambda=(lon-12)*rad, phi=lat*rad;
    const u=Math.cos(phi)*Math.cos(lambda);
    return [radius*Math.cos(phi)*Math.sin(lambda),radius*(u*Math.sin(tilt)-Math.sin(phi)*Math.cos(tilt)),
            Math.sin(phi)*Math.sin(tilt)+u*Math.cos(tilt)];
  }
  function meridian(start,end,coord) {
    c.beginPath();
    let draw = false;
    for (let a=start; a<=end; a+=1) {
      const [x,y,z] = coord(a);
      if (z>0) { if (draw) c.lineTo(x,y); else c.moveTo(x,y); }
      draw=z>0;
    }
    c.stroke();
  }
  c.strokeStyle='#5eabc13a'; c.lineWidth=.65;
  for(let lon=-180;lon<180;lon+=15) meridian(-90,90,a=>point(lon,a));
  for(let lat=-75;lat<=75;lat+=15) meridian(-180,180,a=>point(a,lat));
  const mask = document.createElement('canvas');
  mask.width=2160; mask.height=1080;
  const m=mask.getContext('2d');
  m.scale(.2,.2);
  m.fill(new Path2D(window.TSRWorld),'evenodd');
  const land=m.getImageData(0,0,2160,1080).data;
  for(let lat=-84;lat<86;lat+=1.02) {
    const step=1.04/Math.cos(lat*rad);
    for(let lon=-180;lon<180;lon+=step) {
      const [x,y,z]=point(lon,lat);
      if(z<.045 || !land[(Math.floor((90-lat)*6)*2160+Math.floor((180+lon)*6))*4+3]) continue;
      const intensity=Math.min(1,Math.max(0,.52+(x-y)*.0022));
      c.globalAlpha = (.44+rand()*.54)*(.6+.4*z);
      dot(x,y,.43+.92*Math.sqrt(z),'rgb('+[38+intensity*31,118+intensity*127,222-intensity*16].join(',')+')');
    }
  }
  c.globalAlpha=1;
  ring(0,0,radius,radius,0,'#4fc7df8a',1.25);
  const links=[
    [-73,41,-62,-201],[-46,-22,-185,88],[-6,34,-52,-58],[19,-32,102,92],
    [76,22,121,-123],[53,25,90,-84],[97,43,67,-253],[31,55,43,-156],
    [-17,16,-98,-55],[39,1,80,2]
  ];
  const [hx,hy]=point(7,51);
  function beacon(x,y,color,major=false) {
    bloom(x,y,major?37:18,color+'77');
    ring(x,y,major?13:7,major?13:7,0,color+'99');
    if(major) ring(x,y,21,21,0,color+'60');
    dot(x,y,major?6:3.3,color);
    dot(x,y,major?3.5:1.55,'#eefffc');
  }
  for(const [i,[lon,lat,cx,cy]] of links.entries()) {
    const [x,y]=point(lon,lat);
    const color=i%3===0?'#62b6ff':'#55f9ce';
    c.lineWidth=1.3;
    c.strokeStyle=color+'d0'; c.shadowColor=color; c.shadowBlur=9;
    c.beginPath(); c.moveTo(x,y); c.quadraticCurveTo(cx,cy,hx,hy); c.stroke();
    c.shadowBlur=0;
    const t=.1+.68*rand(), s=1-t;
    const px=x*s*s+2*s*t*cx+hx*t*t,py=y*s*s+2*s*t*cy+hy*t*t;
    bloom(px,py,8,color+'99');
    dot(px,py,1.8,'#e2ffff');
    beacon(x,y,color);
  }
  beacon(hx,hy,'#69ffda',true);
  for(const [x,y] of [[236,-73],[-237,70],[123,214],[-137,-205]]) dot(x,y,2.25,'#64b1c8');
})();
