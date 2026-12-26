/* VYREX City: the 3D engine. Raw WebGL 2, no library and no download, so the show runs
   with the network cable out (docs/DECISIONS.md D-044).

   One frame:
     1. the city upside down into a small picture      -> reflections on the wet streets
     2. sky, city, streets, beams, shields, sparks     -> a high-range picture
     3. the bright parts blurred over several sizes    -> glow
     4. everything put together with film-like colours -> the screen
   The quality steps down by itself when a laptop cannot keep up. */
'use strict';
const VC = window.VC = window.VC || {};

/* ---------------------------------------------------------------- small maths */
VC.clamp = (x, a = 0, b = 1) => x < a ? a : x > b ? b : x;
VC.mix = (a, b, t) => a + (b - a) * t;
VC.ease = t => { t = VC.clamp(t); return t * t * (3 - 2 * t); };
VC.rng = seed => () => { seed = seed + 0x6D2B79F5 | 0; let t = Math.imul(seed ^ seed >>> 15, 1 | seed); t = t + Math.imul(t ^ t >>> 7, 61 | t) ^ t; return ((t ^ t >>> 14) >>> 0) / 4294967296; };
const V = VC.V = {
  add: (a, b) => [a[0] + b[0], a[1] + b[1], a[2] + b[2]], sub: (a, b) => [a[0] - b[0], a[1] - b[1], a[2] - b[2]],
  mul: (a, k) => [a[0] * k, a[1] * k, a[2] * k], dot: (a, b) => a[0] * b[0] + a[1] * b[1] + a[2] * b[2],
  cross: (a, b) => [a[1] * b[2] - a[2] * b[1], a[2] * b[0] - a[0] * b[2], a[0] * b[1] - a[1] * b[0]],
  len: a => Math.hypot(a[0], a[1], a[2]), norm: a => { const l = Math.hypot(a[0], a[1], a[2]) || 1; return [a[0] / l, a[1] / l, a[2] / l]; },
  mix: (a, b, t) => [a[0] + (b[0] - a[0]) * t, a[1] + (b[1] - a[1]) * t, a[2] + (b[2] - a[2]) * t],
};
function perspective(fov, asp, n, f) { const t = 1 / Math.tan(fov / 2), k = 1 / (n - f); return [t / asp, 0, 0, 0, 0, t, 0, 0, 0, 0, (f + n) * k, -1, 0, 0, 2 * f * n * k, 0]; }
function lookAt(e, r, u, f) { return [r[0], u[0], -f[0], 0, r[1], u[1], -f[1], 0, r[2], u[2], -f[2], 0, -V.dot(r, e), -V.dot(u, e), V.dot(f, e), 1]; }
function mul4(a, b) { const o = new Array(16); for (let c = 0; c < 4; c++) for (let r = 0; r < 4; r++) o[c * 4 + r] = a[r] * b[c * 4] + a[4 + r] * b[c * 4 + 1] + a[8 + r] * b[c * 4 + 2] + a[12 + r] * b[c * 4 + 3]; return o; }

/* ---------------------------------------------------------------- shaders */
const HEAD = `#version 300 es
precision highp float; precision highp int;
`;
const COMMON = `
uniform float u_time, u_threat, u_safe; uniform vec3 u_eye;
uniform vec4 u_lp[10], u_lc[10], u_pp[4], u_pc[4];
const vec3 MOON = vec3(-.46,.52,-.72);
float h11(float p){p=fract(p*.1031);p*=p+33.33;p*=p+p;return fract(p);}
float h21(vec2 p){vec3 q=fract(vec3(p.xyx)*.1031);q+=dot(q,q.yzx+33.33);return fract((q.x+q.y)*q.z);}
float noise(vec2 p){vec2 i=floor(p),f=fract(p);f=f*f*(3.-2.*f);return mix(mix(h21(i),h21(i+vec2(1,0)),f.x),mix(h21(i+vec2(0,1)),h21(i+vec2(1,1)),f.x),f.y);}
float fbm(vec2 p){float a=.5,s=0.;for(int i=0;i<4;i++){s+=a*noise(p);p=mat2(1.6,1.2,-1.2,1.6)*p;a*=.5;}return s;}
vec3 horizon(vec3 d){float s=max(dot(normalize(vec3(d.x,0.,d.z)+1e-5),normalize(vec3(-.35,0.,-.94))),0.);
  vec3 c=mix(vec3(.011,.022,.058),vec3(.075,.048,.120),pow(s,3.)*.8);
  c=mix(c,vec3(.125,.007,.010),u_threat*.8); return mix(c,vec3(.010,.075,.088),u_safe*.6);}
vec3 fog(vec3 c,vec3 w){vec3 d=w-u_eye;float l=length(d);return mix(c,horizon(d/l)*.75,1.-exp(-pow(l*.0046,1.8)));}
vec3 lamps(vec3 w,vec3 n){vec3 s=vec3(0);for(int i=0;i<10;i++){if(u_lp[i].w<=0.)continue;vec3 d=u_lp[i].xyz-w;float l=length(d),a=max(1.-l/u_lp[i].w,0.);s+=u_lc[i].rgb*a*a*(.25+.75*max(dot(n,d/l),0.));}return s;}
vec3 rings(vec3 w){vec3 s=vec3(0);for(int i=0;i<4;i++){if(u_pc[i].a<=0.)continue;float d=length(w.xz-u_pp[i].xy)-u_pp[i].z;float b=exp(-d*d/(u_pp[i].w*u_pp[i].w));float t=d<0.?exp(d/(u_pp[i].w*5.))*.25:0.;s+=u_pc[i].rgb*(b+t)*u_pc[i].a;}return s;}
`;
const VS_SOLID = HEAD + `
layout(location=0) in vec3 a_pos; layout(location=1) in vec3 a_nrm;
layout(location=2) in vec4 i_pr; layout(location=3) in vec4 i_ss; layout(location=4) in vec4 i_ck; layout(location=5) in vec4 i_st;
uniform mat4 u_vp; uniform float u_flip;
out vec3 v_w, v_n, v_l, v_ln; flat out vec4 v_ss, v_ck, v_st;
void main(){ vec3 p=a_pos*i_ss.xyz, n=a_nrm/max(i_ss.xyz,1e-3); v_l=p; v_ln=a_nrm; float c=cos(i_pr.w), s=sin(i_pr.w);
  p=vec3(c*p.x+s*p.z,p.y,-s*p.x+c*p.z); n=vec3(c*n.x+s*n.z,n.y,-s*n.x+c*n.z);
  v_w=p+i_pr.xyz; v_n=n; v_ss=i_ss; v_ck=i_ck; v_st=i_st; gl_Position=u_vp*vec4(v_w.x,v_w.y*u_flip,v_w.z,1.); }`;
/* kinds: 0 building, 1 light, 2 plain, 3 vault, 4 tower, 5 bait, 6 tree, 7 rock, 8 virus */
const FS_SOLID = HEAD + COMMON + `
in vec3 v_w, v_n, v_l, v_ln; flat in vec4 v_ss, v_ck, v_st; uniform float u_flip; out vec4 o;
void main(){
  if(u_flip<0.&&v_w.y<.02) discard;
  vec3 N=normalize(v_n), E=normalize(u_eye-v_w), base=v_ck.rgb, em=vec3(0), c; int k=int(v_ck.a+.5);
  float fr=pow(1.-max(dot(N,E),0.),3.), hh=clamp(v_l.y/max(v_ss.y,.01),0.,1.), seed=v_ss.w, inf=v_st.x, sh=v_st.y, al=v_st.z, dk=v_st.w;
  if(k==1){ o=vec4(fog(base*(1.+al),v_w),1.); return; }
  if(k==8){ float r=length(v_l); vec3 v=mix(vec3(.10,.004,.008),base,smoothstep(.62,1.05,r/ v_ss.x)); v+=base*fr*2.2+base*(.35+.35*sin(u_time*5.+r*6.)); o=vec4(v,1.); return; }
  float ao=mix(.45,1.,smoothstep(0.,2.4,v_w.y));
  if(k==7){ float t=fbm(v_w.xz*.22+v_w.y*.31); base=mix(vec3(.030,.030,.045),vec3(.10,.085,.095),t); ao=1.; }
  vec3 sky=mix(vec3(.010,.014,.030),vec3(.030,.044,.092),N.y*.5+.5);
  vec3 lit=sky*ao+vec3(.26,.36,.62)*max(dot(N,normalize(MOON)),0.)*.34*ao+lamps(v_w,N);
  c=base*lit*2.6;
  bool side=abs(v_ln.y)<.5;
  if(k==0||k==4||k==3||k==5){
    float u=abs(v_ln.x)>abs(v_ln.z)?v_l.z:v_l.x;
    if(k!=0) u=atan(v_l.z,v_l.x)*max(v_ss.x,v_ss.z)*.5;
    if(side&&k==0){
      vec2 g=vec2(u*2.1+.5,v_l.y*2.15), id=floor(g), f=fract(g), w=fwidth(g);
      float r=h21(id+seed*91.7+vec2(abs(v_ln.x)*17.,v_ln.z*5.)), t=h21(id*1.7+seed*13.);
      vec2 a=smoothstep(vec2(.17,.24)-w,vec2(.17,.24)+w,f)*(1.-smoothstep(vec2(.83,.80)-w,vec2(.83,.80)+w,f));
      float far=smoothstep(.45,1.1,max(w.x,w.y)), m=mix(a.x*a.y,.38,far);
      float fl=h21(vec2(id.y,seed*37.)), p0=.10+.34*h11(seed*7.3)+.42*step(.88,fl)-.09*step(fl,.22), on=step(r,p0); on=mix(on,p0*.8,far);
      if(hh<.02) on=0.;
      vec3 wc=t<.62?vec3(1.,.56,.20):t<.86?vec3(1.,.80,.52):vec3(.42,.68,1.);
      float tw=.75+.25*sin(u_time*.4+r*40.);
      vec3 win=wc*on*tw*(.30+1.9*t*t+.5*r);
      float gl=step(.72,h21(id+floor(u_time*3.)*.37));
      vec3 bad=vec3(1.7,.10,.07)*(.35+.9*gl);
      float front=inf*1.35-hh+(noise(vec2(u,v_l.y)*1.4+seed*9.)-.5)*.3, mk=smoothstep(0.,.12,front);
      win=mix(win,bad,mk*step(.001,inf)); win=mix(win,vec3(.35,1.05,1.25)*(.4+.8*on),sh); win*=1.-dk*(1.-.12*step(.9,r));
      em+=win*m;
      c=mix(c,vec3(.05,.004,.006),mk*.7*step(.001,inf)); em+=vec3(2.6,.35,.12)*exp(-front*front*260.)*step(.001,inf)*(1.-step(1.3,inf));
      c+=horizon(reflect(-E,N))*(fr*.9+.10*m);
      em+=vec3(1.,.55,.12)*al*(.10+.35*pow(hh,2.));
    } else if(k==0){ c+=vec3(1.,.55,.12)*al*.25; c=mix(c,vec3(.25,.01,.01),inf*.5)+vec3(.05,.35,.42)*sh*.5; }
    else if(k==4){ float s=abs(fract(u*.55)-.5), w=fwidth(u*.55), l=1.-smoothstep(.06,.06+w*1.5,s); float run=pow(fract(v_w.y*.09-u_time*.28),9.), sp=fract((v_l.y+u*1.6)*.42); l=max(l,(1.-smoothstep(.05,.05+fwidth((v_l.y+u*1.6)*.42)*1.5,abs(sp-.5)))*.45);
      c=vec3(.006,.016,.024)+lit*.05;
      em+=base*l*(.35+3.2*run+1.6*al)*step(.5,float(side)); c+=horizon(reflect(-E,N))*(fr+.2)+base*(fr*.30+.045); }
    else { vec3 g=k==3?vec3(1.,.47,.10):vec3(1.,.50,.12); float s=abs(fract(u*1.3)-.5); c=g*(.055+dot(lit,vec3(.6)))+g*fr*.6; em+=g*(1.-smoothstep(.04,.10,s))*(side?.55:.12)*(.7+.3*sin(u_time*1.3+v_l.y*2.));
      if(k==5&&al>0.){ float sc=step(.5,fract(v_w.y*3.2-u_time*1.6)); if(al>.5&&sc>.5&&h21(gl_FragCoord.xy)<al*.62) discard; em=mix(em,vec3(.25,1.1,1.3)*(.25+.6*sc),al); }
      em=mix(em,vec3(1.8,.12,.08)*(.5+.5*sin(u_time*7.+v_l.y*3.)),inf); c=mix(c,vec3(.3,.01,.01),inf*.6); em=mix(em,vec3(.10,.55,.70)*(.3+.7*step(.5,fract(v_l.y*2.))),sh*.7); }
  }
  if(k==6) c=base*(lit*1.8+.02);
  c+=em+rings(v_w)*(.18+.5*fr)*(.4+.6*hh);
  o=vec4(fog(c,v_w),1.);
}`;
const FS_GROUND = HEAD + COMMON + `
in vec3 v_w, v_n, v_l, v_ln; flat in vec4 v_ss, v_ck, v_st; uniform sampler2D u_refl; uniform vec2 u_res; uniform float u_mirror; out vec4 o;
void main(){
  vec2 p=v_w.xz, a=abs(mod(p+5.,10.)-5.); float r=length(p), wd=(abs(p.x)<4.9)?2.1:1.45, w=max(fwidth(p.x),fwidth(p.y));
  float rx=1.-smoothstep(wd-w,wd+w,a.x), rz=1.-smoothstep(1.45-w,1.45+w,a.y), road=max(rx,rz), plaza=1.-smoothstep(12.-w,12.+w,r), edge=smoothstep(54.4-w,54.4+w,r);
  road*=1.-edge; float n=fbm(p*.55), fine=noise(p*7.);
  vec3 c=mix(vec3(.013,.014,.021)*(.8+.4*fine),vec3(.0045,.0055,.0095)*(.8+.5*fine),road);
  float kerb=(1.-smoothstep(.0,.07+w,abs(a.x-wd)))*(1.-rz)+(1.-smoothstep(.0,.07+w,abs(a.y-1.45)))*(1.-rx); c+=vec3(.014,.016,.022)*kerb*(1.-edge);
  float dx=(1.-smoothstep(.03,.05+w,a.x))*step(.5,fract(p.y*.5))*(1.-rz), dz=(1.-smoothstep(.03,.05+w,a.y))*step(.5,fract(p.x*.5))*(1.-rx); 
  c+=vec3(.085,.075,.055)*(dx+dz)*(1.-edge)*(1.-plaza);
  float x1=step(abs(a.y-2.05),.32)*rx*step(.5,fract(p.x*1.6)), x2=step(abs(a.x-2.05-(wd-1.45)),.32)*rz*step(.5,fract(p.y*1.6)); c+=vec3(.030)*(x1+x2)*(1.-plaza)*(1.-edge);
  float wet=mix(.16,1.,road)*(.40+.9*smoothstep(.30,.66,n));
  if(plaza>0.){ float q=abs(fract(r*.5)-.5), ang=atan(p.y,p.x); vec3 pc=vec3(.008,.011,.018)*(.8+.4*step(.5,fract(ang*3.8197+floor(r*.5)*.5)));
    float ln=1.-smoothstep(.02,.03+w,abs(q-.5)); pc+=vec3(.06,.42,.52)*ln*(.35+.65*pow(.5+.5*sin(r*.9-u_time*1.6),3.)); c=mix(c,pc,plaza); wet=mix(wet,.55,plaza); }
  if(edge>0.){ c=mix(c,vec3(.011,.013,.020)*(.8+.4*step(.5,fract(atan(p.y,p.x)*28.))),edge); wet=mix(wet,.2,edge); }
  vec3 N=normalize(vec3((noise(p*2.3)-.5)*.10,1.,(noise(p*2.3+9.)-.5)*.10)), E=normalize(u_eye-v_w);
  vec2 lamp=abs(abs(a)-1.75); float pool=exp(-dot(lamp,lamp)*.55); vec3 warm=vec3(1.,.55,.22)*pool*.42*(1.-edge)*(1.-plaza);
  c*=1.+vec3(.30,.38,.60)*1.2; c+=(c*2.+.012)*(warm*7.+lamps(v_w+vec3(0,.02,0),vec3(0,1,0))*5.)+lamps(v_w,vec3(0,1,0))*.035+rings(v_w)*.55;
  if(u_mirror>0.){ vec2 uv=gl_FragCoord.xy/u_res+N.xz*vec2(.10,.22); vec3 s=vec3(0); for(int i=0;i<5;i++) s+=min(texture(u_refl,uv+vec2(0.,-float(i)*.011)*(.4+fine)).rgb,vec3(6.)); s*=.2;
    float f=.22+.78*pow(1.-max(dot(N,E),0.),3.); c+=s*f*wet*1.9; } else c+=horizon(reflect(-E,N))*wet*.12;
  o=vec4(fog(c,v_w),1.);
}`;
const VS_FULL = HEAD + `out vec2 v; void main(){ v=vec2((gl_VertexID<<1)&2,gl_VertexID&2); gl_Position=vec4(v*2.-1.,1.,1.); }`;
const FS_SKY = HEAD + COMMON + `
in vec2 v; uniform vec3 u_f,u_r,u_u; uniform vec2 u_tan; uniform vec2 u_side; out vec4 o;
void main(){ vec2 q=v*2.-1.; q-=u_side; vec3 d=normalize(u_f+u_r*q.x*u_tan.x+u_u*q.y*u_tan.y), hz=horizon(d), c; float y=d.y;
  vec3 zen=mix(vec3(.0018,.0034,.012),vec3(.012,.0010,.003),u_threat*.7); c=mix(hz,zen,pow(clamp(y*1.7,0.,1.),.42));
  if(y>-.02){ vec3 g=floor(d*150.), sf=fract(d*150.)-.5; float s=h21(g.xy+g.z*37.), t=h21(g.yz+g.x*11.); c+=vec3(.8,.9,1.)*step(.9950,s)*exp(-dot(sf,sf)*(34.+60.*t))*(.5+2.2*t*t)*(.6+.4*sin(u_time*(1.+t*2.)+s*900.))*smoothstep(.02,.3,y)*(1.-u_threat*.6);
    float m=dot(d,normalize(MOON)); c+=vec3(1.5,1.55,1.7)*smoothstep(.99925,.99945,m)*(.75+.25*noise(d.xy*90.))+vec3(.20,.26,.42)*pow(max(m,0.),90.)*.55+vec3(.10,.12,.2)*pow(max(m,0.),9.)*.35;
    if(u_safe>0.){ float a=atan(d.x,-d.z), w=fbm(vec2(a*2.6+u_time*.035,u_time*.05)), h=.20+.24*w, b=smoothstep(h-.02,h+.02,y)*exp(-(y-h)*5.5)*(.4+.6*noise(vec2(a*34.+w*9.,u_time*.35)));
      c+=mix(vec3(.05,.95,.55),vec3(.15,.45,1.),clamp((y-h)*3.,0.,1.))*b*u_safe*.85; } }
  if(y<0.){ float t=(-34.-u_eye.y)/y; vec2 p=(u_eye+d*t).xz; float far=1.-exp(-t*.0042); vec2 m=vec2(u_time*.5,u_time*.2); float n=fbm(p*.026+m*.04), n2=fbm(p*.026+vec2(-.5,-.8)*.35+m*.04);
    vec3 cl=mix(vec3(.003,.005,.014),vec3(.034,.044,.088),smoothstep(.30,.80,n)); cl+=vec3(.13,.17,.30)*max(n-n2,0.)*1.7; cl=mix(cl,cl*vec3(2.4,.40,.40),u_threat*.8); cl=mix(cl,cl*vec3(.6,1.5,1.5),u_safe*.5);
    c=mix(cl,hz,clamp(far,0.,1.)); }
  o=vec4(c,1.); }`;
/* messages on the roads: each car drives its line for ever, computed on the graphics card */
const VS_CAR = HEAD + `
layout(location=0) in vec3 a_pos; layout(location=2) in vec4 i_a; layout(location=3) in vec4 i_b; layout(location=4) in vec4 i_c;
uniform mat4 u_vp; uniform float u_flip,u_time,u_cut,u_threat; out vec3 v_c;
float by(float z){float s=clamp((z-57.)/150.,0.,1.);return 15.*s*s*(3.-2.*s);}
void main(){ float s=fract(i_b.y+u_time*i_b.x/i_b.z), f=smoothstep(0.,.04,s)*smoothstep(1.,.96,s); vec2 d=i_a.zw, q=i_a.xy+d*s*i_b.z; vec3 z=vec3(.17,.14,.72)*f;
  if(i_c.w>.5) z*=1.-smoothstep(0.,.12,u_cut);
  vec3 p=a_pos*z; p=vec3(d.x*p.z+d.y*p.x,p.y,d.y*p.z-d.x*p.x); p+=vec3(q.x,.16+(i_c.w>.5?by(q.y):0.),q.y);
  v_c=i_c.rgb*(a_pos.z>0.?1.35:.35); gl_Position=u_vp*vec4(p.x,p.y*u_flip,p.z,1.); }`;
const FS_FLAT = HEAD + `in vec3 v_c; out vec4 o; void main(){ o=vec4(v_c,1.); }`;
const VS_BRIDGE = HEAD + `
layout(location=0) in vec2 a; uniform mat4 u_vp; uniform float u_flip,u_time,u_cut; out vec3 v;
float h11(float p){p=fract(p*.1031);p*=p+33.33;p*=p+p;return fract(p);}
void main(){ float z=57.+a.y*150., s=clamp(a.y,0.,1.), y=15.*s*s*(3.-2.*s)+.05, id=floor(a.y*50.), r=h11(id+3.);
  float t=max(u_cut*3.2-r*.7-abs(a.y-.35)*1.2,0.); y-=t*t*26.; float x=a.x*2.3*(1.+t*.15)+(r-.5)*t*7.; v=vec3(a.x,a.y,clamp(1.-t*.9,0.,1.)); gl_Position=u_vp*vec4(x,y*u_flip,z,1.); }`;
const FS_BRIDGE = HEAD + `in vec3 v; uniform float u_time,u_threat; out vec4 o;
void main(){ float x=abs(v.x), e=smoothstep(.90,.97,x)*1.5, l=(1.-smoothstep(.02,.05,abs(x-.0)))*step(.5,fract(v.y*60.)), g=step(.86,fract(v.y*50.))*.25;
  float w=pow(.5+.5*sin(v.y*46.+(v.x>0.?-1.:1.)*u_time*2.6),12.)*.5*(1.-smoothstep(.55,.9,x));
  vec3 c=mix(vec3(.30,.42,1.),vec3(1.,.12,.10),u_threat); o=vec4(c*(e+l*.5+g+w+.10)*v.z*(1.-smoothstep(.8,1.,v.y)*.7),1.); }`;
/* the internet: a slow storm of points at the far end of the bridge */
const VS_NET = HEAD + `
layout(location=0) in vec4 a; uniform mat4 u_vp; uniform float u_time,u_px,u_threat; out vec4 v;
void main(){ float r=a.x, t=a.y+u_time*(2.6/(r*.09+1.))*.16+r*.075; vec3 p=vec3(cos(t)*r,sin(t)*r,a.z*(1.-r/70.)+sin(u_time*.4+a.w*40.)*.8);
  float c=.42; p=vec3(p.x,p.y*cos(c)-p.z*sin(c),p.y*sin(c)+p.z*cos(c))+vec3(0.,24.,232.);
  vec3 k=a.w<.60?vec3(.24,.34,1.):a.w<.82?vec3(.62,.30,1.):a.w<.93?vec3(1.,.22,.20):vec3(1.,.9,.8); k=mix(k,vec3(1.,.13,.10),u_threat*.7);
  gl_Position=u_vp*vec4(p,1.); float z=gl_Position.w; gl_PointSize=clamp(u_px*(.42+1.1*fract(a.w*77.))/z,1.,12.); v=vec4(k*(.55+2.6*exp(-r*.060)),1.); }`;
const VS_DOT = HEAD + `
layout(location=0) in vec4 a; layout(location=1) in vec4 b; uniform mat4 u_vp; uniform float u_flip,u_px; out vec4 v;
void main(){ gl_Position=u_vp*vec4(a.x,a.y*u_flip,a.z,1.); gl_PointSize=clamp(u_px*a.w/gl_Position.w,1.,220.); v=b; }`;
const FS_DOT = HEAD + `in vec4 v; out vec4 o; void main(){ vec2 q=gl_PointCoord*2.-1.; float d=dot(q,q); if(d>1.)discard; float a=(1.-d); o=vec4(v.rgb*v.a*a*a,1.); }`;
const VS_BEAM = HEAD + `
layout(location=0) in vec3 a; layout(location=1) in vec4 c; layout(location=2) in vec3 t; uniform mat4 u_vp; uniform float u_flip; out vec4 v; out vec3 q;
void main(){ gl_Position=u_vp*vec4(a.x,a.y*u_flip,a.z,1.); v=c; q=t; }`;
const FS_BEAM = HEAD + `in vec4 v; in vec3 q; uniform float u_time; out vec4 o;
void main(){ float x=abs(q.y), core=exp(-x*x*26.), halo=exp(-x*x*4.)*.22*(1.-x), f=q.z==0.?1.:.35+1.5*pow(.5+.5*sin(q.x*3.2-u_time*q.z),6.); o=vec4((v.rgb*halo+mix(v.rgb,vec3(1.),.45)*core)*f*v.a,1.); }`;
const VS_DOME = HEAD + `
layout(location=0) in vec3 a_pos; uniform mat4 u_vp; uniform float u_flip; uniform vec4 u_d; uniform float u_hy; out vec3 v_p,v_w;
void main(){ v_p=a_pos; v_w=vec3(a_pos.x*u_d.w,a_pos.y*u_d.w*u_hy,a_pos.z*u_d.w)+u_d.xyz; gl_Position=u_vp*vec4(v_w.x,v_w.y*u_flip,v_w.z,1.); }`;
const FS_DOME = HEAD + `in vec3 v_p,v_w; uniform vec3 u_eye,u_col; uniform float u_time,u_on,u_str,u_cells; uniform vec4 u_hit; out vec4 o;
vec3 hex(vec2 p){ const vec2 s=vec2(1.,1.7320508); vec4 c=floor(vec4(p,p-vec2(.5,1.))/s.xyxy)+.5, h=vec4(p-c.xy*s,p-(c.zw+.5)*s); vec4 b=dot(h.xy,h.xy)<dot(h.zw,h.zw)?vec4(h.xy,c.xy):vec4(h.zw,c.zw+.5); vec2 q=abs(b.xy); return vec3(max(dot(q,s*.5),q.x),b.zw); }
float h21(vec2 p){vec3 q=fract(vec3(p.xyx)*.1031);q+=dot(q,q.yzx+33.33);return fract((q.x+q.y)*q.z);}
void main(){ vec3 n=normalize(v_p), E=normalize(u_eye-v_w); vec2 p=n.xz/(1.+n.y)*u_cells; vec3 h=hex(p); float e=smoothstep(.40,.495,h.x), r=h21(h.yz), top=n.y;
  float grow=smoothstep(0.,.12,u_on*1.25-(1.-top)-r*.12); if(grow<=0.)discard;
  float fr=pow(1.-abs(dot(n,E)),2.2), scan=exp(-pow((fract(u_time*.16)-(1.-top))*16.,2.)), front=exp(-pow((u_on*1.25-(1.-top)-r*.12)*9.,2.))*step(u_on,.99);
  float hit=u_hit.w>0.?exp(-pow((distance(n,u_hit.xyz)-(1.-u_hit.w)*1.8)*7.,2.))*u_hit.w*3.:0.;
  float tw=.6+.4*sin(u_time*1.1+r*40.); vec3 c=u_col*(e*(.20+.55*fr+scan*.8+hit)+fr*.34+.018*tw+front*2.2+hit*.25+step(.93,r)*.06*tw);
  o=vec4(c*grow*u_str,1.); }`;
const FS_DOWN = HEAD + `in vec2 v; uniform sampler2D u_t; uniform vec2 u_px; uniform float u_first; out vec4 o; vec3 s(float x,float y){return texture(u_t,v+u_px*vec2(x,y)).rgb;}
void main(){ vec3 a=s(-2.,2.),b=s(0.,2.),c=s(2.,2.),d=s(-2.,0.),e=s(0.,0.),f=s(2.,0.),g=s(-2.,-2.),h=s(0.,-2.),i=s(2.,-2.),j=s(-1.,1.),k=s(1.,1.),l=s(-1.,-1.),m=s(1.,-1.);
  vec3 r=e*.125+(a+c+g+i)*.03125+(b+d+f+h)*.0625+(j+k+l+m)*.125; if(u_first>.5){ r=min(r,vec3(14.)); float q=max(max(r.r,r.g),r.b); r*=smoothstep(.55,1.7,q); } o=vec4(max(r,0.),1.); }`;
const FS_UP = HEAD + `in vec2 v; uniform sampler2D u_t; uniform vec2 u_px; out vec4 o; vec3 s(float x,float y){return texture(u_t,v+u_px*vec2(x,y)).rgb;}
void main(){ o=vec4((s(0.,0.)*4.+(s(1.,0.)+s(-1.,0.)+s(0.,1.)+s(0.,-1.))*2.+s(1.,1.)+s(-1.,1.)+s(1.,-1.)+s(-1.,-1.))/16.,1.); }`;
const FS_FINAL = HEAD + `in vec2 v; uniform sampler2D u_t,u_b; uniform float u_time,u_glitch,u_threat,u_fade; uniform vec2 u_px; out vec4 o;
float h(vec2 p){vec3 q=fract(vec3(p.xyx)*.1031);q+=dot(q,q.yzx+33.33);return fract((q.x+q.y)*q.z);}
vec3 aces(vec3 x){return clamp((x*(2.51*x+.03))/(x*(2.43*x+.59)+.14),0.,1.);}
void main(){ vec2 u=v, q=v-.5; if(u_glitch>.01){ float b=floor(v.y*26.); u.x+=(h(vec2(b,floor(u_time*9.)))-.5)*.05*u_glitch*step(.62,h(vec2(b,floor(u_time*9.)+3.))); }
  float ca=(.0010+.008*u_glitch)*dot(q,q)*4.; vec3 c=vec3(texture(u_t,u+q*ca).r,texture(u_t,u).g,texture(u_t,u-q*ca).b); c+=texture(u_b,u).rgb*.42;
  c=aces(c*1.35); c=pow(c,vec3(1./2.2)); float vg=1.-dot(q,q)*1.1; c*=mix(1.,vg,.9); c=mix(c,c*vec3(1.08,.86,.86),u_threat*.5*(1.-vg)*2.);
  c+=(h(gl_FragCoord.xy+fract(u_time)*61.)-.5)*.022; o=vec4(c*u_fade,1.); }`;

/* ---------------------------------------------------------------- shapes: [x y z nx ny nz]... + triangles */
const Shapes = {
  box() { const v = [], t = []; for (const [n, a, b] of [[[1, 0, 0], [0, 0, -1], [0, 1, 0]], [[-1, 0, 0], [0, 0, 1], [0, 1, 0]], [[0, 1, 0], [1, 0, 0], [0, 0, -1]], [[0, -1, 0], [1, 0, 0], [0, 0, 1]], [[0, 0, 1], [1, 0, 0], [0, 1, 0]], [[0, 0, -1], [-1, 0, 0], [0, 1, 0]]]) {
    const o = v.length / 6; for (const [i, j] of [[-1, -1], [1, -1], [1, 1], [-1, 1]]) v.push(...[0, 1, 2].map(k => (n[k] + a[k] * i + b[k] * j) * .5 + (k === 1 ? .5 : 0)), ...n); t.push(o, o + 1, o + 2, o, o + 2, o + 3); } return { v, t }; },
  /* top radius q lets one shape be a pillar, a tapered tower or a pointed roof */
  tube(n, q) { const v = [], t = [], turn = n === 4 ? Math.PI / 4 : 0, k = n === 4 ? Math.SQRT1_2 : .5, slope = k * (1 - q);
    for (let i = 0; i < n; i++) { const a = i / n * 2 * Math.PI + turn, b = (i + 1) / n * 2 * Math.PI + turn, m = (a + b) / 2, o = v.length / 6, N = s => { const w = V.norm([Math.cos(s), slope, Math.sin(s)]); return w; };
      const na = n > 8 ? N(a) : N(m), nb = n > 8 ? N(b) : N(m); v.push(Math.cos(a) * k, 0, Math.sin(a) * k, ...na, Math.cos(b) * k, 0, Math.sin(b) * k, ...nb, Math.cos(b) * k * q, 1, Math.sin(b) * k * q, ...nb, Math.cos(a) * k * q, 1, Math.sin(a) * k * q, ...na); t.push(o, o + 2, o + 1, o, o + 3, o + 2);
      if (q > 0) { const p = v.length / 6; v.push(0, 1, 0, 0, 1, 0, Math.cos(a) * k * q, 1, Math.sin(a) * k * q, 0, 1, 0, Math.cos(b) * k * q, 1, Math.sin(b) * k * q, 0, 1, 0); t.push(p, p + 2, p + 1); } } return { v, t }; },
  ball(nx, ny, half) { const v = [], t = []; for (let j = 0; j <= ny; j++) for (let i = 0; i <= nx; i++) { const a = i / nx * 2 * Math.PI, b = j / ny * (half ? Math.PI / 2 : Math.PI), p = [Math.sin(b) * Math.cos(a), Math.cos(b), Math.sin(b) * Math.sin(a)]; v.push(...p, ...p); if (i < nx && j < ny) { const o = j * (nx + 1) + i; t.push(o, o + 1, o + nx + 1, o + 1, o + nx + 2, o + nx + 1); } } return { v, t }; },
  torus(n, m, r) { const v = [], t = []; for (let i = 0; i <= n; i++) for (let j = 0; j <= m; j++) { const a = i / n * 2 * Math.PI, b = j / m * 2 * Math.PI, N = [Math.cos(b) * Math.cos(a), Math.sin(b), Math.cos(b) * Math.sin(a)]; v.push(Math.cos(a) + N[0] * r, N[1] * r, Math.sin(a) + N[2] * r, ...N); if (i < n && j < m) { const o = i * (m + 1) + j; t.push(o, o + 1, o + m + 1, o + 1, o + m + 2, o + m + 1); } } return { v, t }; },
  gem() { const v = [], t = [], P = [[0, 1, 0], [1, 0, 0], [0, 0, 1], [-1, 0, 0], [0, 0, -1], [0, -1, 0]]; for (const f of [[0, 2, 1], [0, 3, 2], [0, 4, 3], [0, 1, 4], [5, 1, 2], [5, 2, 3], [5, 3, 4], [5, 4, 1]]) { const [a, b, c] = f.map(i => P[i]), n = V.norm(V.cross(V.sub(b, a), V.sub(c, a))), o = v.length / 6; for (const p of [a, b, c]) v.push(...p, ...n); t.push(o, o + 1, o + 2); } return { v, t }; },
  /* a ball with spikes: everybody knows what that means */
  virus() { const g = Shapes.ball(16, 10); g.v = g.v.map((x, i) => i % 6 < 3 ? x * .62 : x); for (let i = 0; i < 18; i++) { const y = 1 - (i + .5) / 18 * 2, a = i * 2.39996, r = Math.sqrt(1 - y * y), d = [Math.cos(a) * r, y, Math.sin(a) * r], s = V.norm(V.cross(d, Math.abs(d[1]) > .9 ? [1, 0, 0] : [0, 1, 0])), u = V.cross(s, d);
    for (const [r0, h0, r1, h1] of [[.09, .55, .035, .95], [.035, .93, .12, 1.02], [.12, 1.02, .0, 1.12]]) { const o = g.v.length / 6; for (let k = 0; k <= 6; k++) { const q = k / 6 * 2 * Math.PI, w = V.add(V.mul(s, Math.cos(q)), V.mul(u, Math.sin(q))); g.v.push(...V.add(V.mul(d, h0), V.mul(w, r0)), ...w, ...V.add(V.mul(d, h1), V.mul(w, r1)), ...w); if (k < 6) { const e = o + k * 2; g.t.push(e, e + 1, e + 2, e + 1, e + 3, e + 2); } } } } return g; },
  disc(r, n) { const v = [0, 0, 0, 0, 1, 0], t = []; for (let i = 0; i <= n; i++) { const a = i / n * 2 * Math.PI; v.push(Math.cos(a) * r, 0, Math.sin(a) * r, 0, 1, 0); if (i < n) t.push(0, i + 2, i + 1); } return { v, t }; },
  /* the underside of the floating island */
  rock(R, H) { const n = 72, m = 16, P = [], rnd = VC.rng(5), wob = Array.from({ length: 9 }, () => [rnd() * 6.28, 2 + Math.floor(rnd() * 9), rnd()]), v = [], t = [];
    for (let j = 0; j <= m; j++) for (let i = 0; i <= n; i++) { const a = (i % n) / n * 2 * Math.PI, k = j / m; let w = 0; for (const [p, f, s] of wob) w += Math.sin(a * f + p + k * 7 * s) * .07 * s; const r = R * Math.pow(1 - k, .62) * (1 + w * Math.min(1, k * 5)) + (j === m ? 0 : .01); P.push([Math.cos(a) * r, -Math.pow(k, .85) * H * (1 + w * .8) - (k > 0 ? Math.abs(Math.sin(a * 11 + k * 9)) * 2.4 * k : 0), Math.sin(a) * r]); }
    for (let j = 0; j < m; j++) for (let i = 0; i < n; i++) { const o = j * (n + 1) + i, q = [P[o], P[o + 1], P[o + n + 1], P[o + n + 2]]; for (const f of [[0, 1, 2], [1, 3, 2]]) { const [a, b, c] = f.map(x => q[x]), N = V.norm(V.cross(V.sub(b, a), V.sub(c, a))), e = v.length / 6; for (const p of [a, b, c]) v.push(...p, ...N); t.push(e, e + 1, e + 2); } } return { v, t }; },
};

/* ---------------------------------------------------------------- the renderer */
const STRIDE = 16, SPARE = 90;               // numbers per object; room for moving objects per shape
VC.Engine = class {
  constructor(canvas, quality) {
    this.canvas = canvas;
    const gl = this.gl = canvas.getContext('webgl2', { antialias: false, alpha: false, depth: false, powerPreference: 'high-performance', preserveDrawingBuffer: false });
    if (!gl) throw new Error('This browser has no WebGL 2');
    this.hdr = !!gl.getExtension('EXT_color_buffer_float') || !!gl.getExtension('EXT_color_buffer_half_float'); gl.getExtension('OES_texture_float_linear');
    this.fmt = this.hdr ? [gl.RGBA16F, gl.RGBA, gl.HALF_FLOAT] : [gl.RGBA8, gl.RGBA, gl.UNSIGNED_BYTE];
    this.maxAA = Math.max(0, ...(gl.getInternalformatParameter(gl.RENDERBUFFER, this.fmt[0], gl.SAMPLES) || [0]));
    this.p = this.programs(); this.empty = gl.createVertexArray(); this.groups = {}; this.levels = this.steps();
    this.q = quality ?? 0; this.locked = quality != null; this.slow = this.calm = 0; this.avg = 16; this.hold = 45e3; this.since = 1e9;
    this.lp = new Float32Array(40); this.lc = new Float32Array(40); this.pp = new Float32Array(16); this.pc = new Float32Array(16);
    this.dots = { data: new Float32Array(8 * 9000), n: 0 }; this.ribs = { data: new Float32Array(10 * 60000), n: 0 };
    this.dots.vao = this.stream(this.dots, [[0, 4, 0], [1, 4, 16]], 32); this.ribs.vao = this.stream(this.ribs, [[0, 3, 0], [1, 4, 12], [2, 3, 28]], 40);
    this.domeMesh = this.mesh(Shapes.ball(64, 24, true)); this.makeBridge(); this.makeNet(); this.size();
  }
  /* the big world (big/engine.js) brings its own shaders and quality steps */
  steps() { return [[1, 4, .5], [.85, 4, .5], [.75, 2, .4], [.62, 0, .33], [.5, 0, 0]]; }
  programs() { const P = (v, f) => this.program(v, f); return { solid: P(VS_SOLID, FS_SOLID), ground: P(VS_SOLID, FS_GROUND), sky: P(VS_FULL, FS_SKY), car: P(VS_CAR, FS_FLAT), bridge: P(VS_BRIDGE, FS_BRIDGE), net: P(VS_NET, FS_DOT), dot: P(VS_DOT, FS_DOT), beam: P(VS_BEAM, FS_BEAM), dome: P(VS_DOME, FS_DOME), down: P(VS_FULL, FS_DOWN), up: P(VS_FULL, FS_UP), final: P(VS_FULL, FS_FINAL) }; }
  program(vs, fs) { const gl = this.gl, p = gl.createProgram(); for (const [t, s] of [[gl.VERTEX_SHADER, vs], [gl.FRAGMENT_SHADER, fs]]) { const h = gl.createShader(t); gl.shaderSource(h, s); gl.compileShader(h); if (!gl.getShaderParameter(h, gl.COMPILE_STATUS)) throw new Error('shader: ' + gl.getShaderInfoLog(h)); gl.attachShader(p, h); }
    gl.linkProgram(p); if (!gl.getProgramParameter(p, gl.LINK_STATUS)) throw new Error('program: ' + gl.getProgramInfoLog(p)); const u = {}; for (let i = 0; i < gl.getProgramParameter(p, gl.ACTIVE_UNIFORMS); i++) { const a = gl.getActiveUniform(p, i), n = a.name.replace('[0]', ''); u[n] = gl.getUniformLocation(p, a.name); } return { p, u }; }
  mesh(g) { const gl = this.gl, vao = gl.createVertexArray(); gl.bindVertexArray(vao); const b = gl.createBuffer(); gl.bindBuffer(gl.ARRAY_BUFFER, b); gl.bufferData(gl.ARRAY_BUFFER, new Float32Array(g.v), gl.STATIC_DRAW);
    for (const i of [0, 1]) { gl.enableVertexAttribArray(i); gl.vertexAttribPointer(i, 3, gl.FLOAT, false, 24, i * 12); } const e = gl.createBuffer(); gl.bindBuffer(gl.ELEMENT_ARRAY_BUFFER, e); gl.bufferData(gl.ELEMENT_ARRAY_BUFFER, new Uint16Array(g.t), gl.STATIC_DRAW); gl.bindVertexArray(null); return { vao, n: g.t.length }; }
  stream(s, at, stride) { const gl = this.gl, vao = gl.createVertexArray(); s.buf = gl.createBuffer(); gl.bindVertexArray(vao); gl.bindBuffer(gl.ARRAY_BUFFER, s.buf); gl.bufferData(gl.ARRAY_BUFFER, s.data.byteLength, gl.DYNAMIC_DRAW); for (const [i, n, o] of at) { gl.enableVertexAttribArray(i); gl.vertexAttribPointer(i, n, gl.FLOAT, false, stride, o); } gl.bindVertexArray(null); return vao; }
  makeBridge() { const gl = this.gl, v = []; for (let i = 0; i < 100; i++) { const a = i / 100, b = (i + 1) / 100; v.push(-1, a, 1, a, 1, b - 1e-4, -1, a, 1, b - 1e-4, -1, b - 1e-4); } this.bridge = { vao: gl.createVertexArray(), n: v.length / 2 }; gl.bindVertexArray(this.bridge.vao); gl.bindBuffer(gl.ARRAY_BUFFER, gl.createBuffer()); gl.bufferData(gl.ARRAY_BUFFER, new Float32Array(v), gl.STATIC_DRAW); gl.enableVertexAttribArray(0); gl.vertexAttribPointer(0, 2, gl.FLOAT, false, 0, 0); gl.bindVertexArray(null); }
  makeNet() { const gl = this.gl, r = VC.rng(9), v = []; for (let i = 0; i < 15000; i++) { const arm = Math.floor(r() * 4) / 4 * 6.2832, q = 3 + Math.pow(r(), .7) * 66; v.push(q, arm + (r() - .5) * (1.5 - q / 90) + (r() < .2 ? r() * 6.3 : 0), (r() - .5) * 13, r()); } this.net = { vao: gl.createVertexArray(), n: 15000 }; gl.bindVertexArray(this.net.vao); gl.bindBuffer(gl.ARRAY_BUFFER, gl.createBuffer()); gl.bufferData(gl.ARRAY_BUFFER, new Float32Array(v), gl.STATIC_DRAW); gl.enableVertexAttribArray(0); gl.vertexAttribPointer(0, 4, gl.FLOAT, false, 0, 0); gl.bindVertexArray(null); }

  /* objects: load(shape name -> list of objects) once; moving ones are pushed every frame with add() */
  load(lists) { const gl = this.gl; this.groups = {}; for (const name of Object.keys(lists)) { const g = { mesh: this.mesh(VC.shape(name)), fixed: lists[name].length, n: lists[name].length, ground: name === 'disc' }; g.data = new Float32Array((g.fixed + SPARE) * STRIDE);
      lists[name].forEach((o, i) => { g.data.set(VC.pack(o), i * STRIDE); o.at = [name, i * STRIDE + 12]; }); g.buf = gl.createBuffer(); gl.bindVertexArray(g.mesh.vao); gl.bindBuffer(gl.ARRAY_BUFFER, g.buf); gl.bufferData(gl.ARRAY_BUFFER, g.data.byteLength, gl.DYNAMIC_DRAW);
      for (let i = 0; i < 4; i++) { gl.enableVertexAttribArray(2 + i); gl.vertexAttribPointer(2 + i, 4, gl.FLOAT, false, 64, i * 16); gl.vertexAttribDivisor(2 + i, 1); } this.groups[name] = g; } gl.bindVertexArray(null); }
  loadCars(cars) { const gl = this.gl, m = this.mesh(Shapes.box()), b = gl.createBuffer(); gl.bindVertexArray(m.vao); gl.bindBuffer(gl.ARRAY_BUFFER, b); gl.bufferData(gl.ARRAY_BUFFER, new Float32Array(cars.flat()), gl.STATIC_DRAW); for (let i = 0; i < 3; i++) { gl.enableVertexAttribArray(2 + i); gl.vertexAttribPointer(2 + i, 4, gl.FLOAT, false, 48, i * 16); gl.vertexAttribDivisor(2 + i, 1); } gl.bindVertexArray(null); this.cars = { m, n: cars.length }; }
  state(o, inf, sh, al, dk) { const d = this.groups[o.at[0]].data, i = o.at[1]; d[i] = inf; d[i + 1] = sh; d[i + 2] = al; d[i + 3] = dk; }
  /* throw a city away and free its memory on the graphics card */
  unload(groups) { for (const k in groups) { this.gl.deleteBuffer(groups[k].buf); this.gl.deleteVertexArray(groups[k].mesh.vao); } }
  begin() { for (const k in this.groups) this.groups[k].n = this.groups[k].fixed; this.dots.n = this.ribs.n = 0; }
  add(name, o) { const g = this.groups[name]; if (g.n < g.fixed + SPARE) g.data.set(VC.pack(o), g.n++ * STRIDE); }
  dot(x, y, z, size, r, g, b, a) { const s = this.dots; if (s.n < 9000) { const i = s.n++ * 8, d = s.data; d[i] = x; d[i + 1] = y; d[i + 2] = z; d[i + 3] = size; d[i + 4] = r; d[i + 5] = g; d[i + 6] = b; d[i + 7] = a; } }
  /* a glowing line through points that always faces the camera; a(u) is the strength along it */
  line(pts, width, col, alpha, flow = 0, eye = this.eye) { const s = this.ribs, d = s.data; let run = 0, prev = null; for (let i = 0; i < pts.length; i++) { const p = pts[i], a = pts[Math.max(0, i - 1)], b = pts[Math.min(pts.length - 1, i + 1)], u = i / (pts.length - 1), al = typeof alpha === 'function' ? alpha(u) : alpha, w = typeof width === 'function' ? width(u) : width; if (i) run += V.len(V.sub(p, a));
      const side = V.mul(V.norm(V.cross(V.sub(b, a), V.sub(eye, p))), w), cur = [V.add(p, side), V.sub(p, side), al, run]; if (prev && s.n < 59990) for (const [q, e] of [[prev, 0], [prev, 1], [cur, 0], [prev, 1], [cur, 1], [cur, 0]]) { const o = s.n++ * 10; d[o] = q[e][0]; d[o + 1] = q[e][1]; d[o + 2] = q[e][2]; d[o + 3] = col[0]; d[o + 4] = col[1]; d[o + 5] = col[2]; d[o + 6] = q[2]; d[o + 7] = q[3]; d[o + 8] = e ? -1 : 1; d[o + 9] = flow; } prev = cur; } }

  size() { const gl = this.gl, c = this.canvas, [k, aa, rf] = this.levels[this.q], dpr = Math.min(window.devicePixelRatio || 1, 1.5), W = Math.max(320, Math.round(c.clientWidth * dpr * k)), H = Math.max(180, Math.round(c.clientHeight * dpr * k)), key = W + 'x' + H + '/' + this.q + (this.part ? 'p' : ''); if (key === this.key) return; const w = this.part ? W >> 1 : W, h = this.part ? H >> 1 : H; this.key = key; this.w = w; this.h = h; if (c.width !== W || c.height !== H) { c.width = W; c.height = H; }
    for (const t of this.junk || []) { gl.deleteFramebuffer(t.f); if (t.t) gl.deleteTexture(t.t); if (t.d) gl.deleteRenderbuffer(t.d); if (t.c) gl.deleteRenderbuffer(t.c); } this.junk = [];
    const tex = (w, h, depth) => { const t = gl.createTexture(), f = gl.createFramebuffer(); let d = null; gl.bindTexture(gl.TEXTURE_2D, t); gl.texImage2D(gl.TEXTURE_2D, 0, this.fmt[0], w, h, 0, this.fmt[1], this.fmt[2], null); for (const [a, b] of [[gl.TEXTURE_MIN_FILTER, gl.LINEAR], [gl.TEXTURE_MAG_FILTER, gl.LINEAR], [gl.TEXTURE_WRAP_S, gl.CLAMP_TO_EDGE], [gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE]]) gl.texParameteri(gl.TEXTURE_2D, a, b);
      gl.bindFramebuffer(gl.FRAMEBUFFER, f); gl.framebufferTexture2D(gl.FRAMEBUFFER, gl.COLOR_ATTACHMENT0, gl.TEXTURE_2D, t, 0); if (depth) { d = gl.createRenderbuffer(); gl.bindRenderbuffer(gl.RENDERBUFFER, d); gl.renderbufferStorage(gl.RENDERBUFFER, gl.DEPTH_COMPONENT24, w, h); gl.framebufferRenderbuffer(gl.FRAMEBUFFER, gl.DEPTH_ATTACHMENT, gl.RENDERBUFFER, d); } const o = { t, f, d, w, h }; this.junk.push(o); return o; };
    const s = Math.min(aa, this.maxAA); this.scene = tex(w, h, !s); this.ms = null; if (s) { const f = gl.createFramebuffer(), c2 = gl.createRenderbuffer(), d = gl.createRenderbuffer(); gl.bindFramebuffer(gl.FRAMEBUFFER, f); gl.bindRenderbuffer(gl.RENDERBUFFER, c2); gl.renderbufferStorageMultisample(gl.RENDERBUFFER, s, this.fmt[0], w, h); gl.framebufferRenderbuffer(gl.FRAMEBUFFER, gl.COLOR_ATTACHMENT0, gl.RENDERBUFFER, c2); gl.bindRenderbuffer(gl.RENDERBUFFER, d); gl.renderbufferStorageMultisample(gl.RENDERBUFFER, s, gl.DEPTH_COMPONENT24, w, h); gl.framebufferRenderbuffer(gl.FRAMEBUFFER, gl.DEPTH_ATTACHMENT, gl.RENDERBUFFER, d); this.ms = { f, c: c2, d, w, h }; this.junk.push(this.ms); }
    this.refl = rf ? tex(Math.round(w * rf), Math.round(h * rf), true) : null; this.blooms = []; let a = w, b = h; for (let i = 0; i < 6 && b > 12; i++) { a = Math.max(2, a >> 1); b = Math.max(2, b >> 1); this.blooms.push(tex(a, b)); } gl.bindFramebuffer(gl.FRAMEBUFFER, null); }
  /* One step down after about a second of slow frames. The way back up is slower: better() is called
     where the picture changes anyway, and needs a calm time first. When a step up fails soon, the next
     try waits twice as long, up to ten minutes, so a weak computer does not go up and down. */
  pace(ms) { if (this.locked || ms > 250) return; this.avg += (ms - this.avg) * .06; this.since += ms; this.calm = this.avg < 21 ? this.calm + ms : 0; this.slow = this.avg > 24 ? this.slow + 1 : 0;
    if (this.slow > 55 && this.q < this.levels.length - 1) { this.q++; this.slow = this.calm = 0; this.avg = 16; if (this.since < 9e4) this.hold = Math.min(this.hold * 2, 6e5); } }
  better() { if (this.locked || !this.q || this.calm < this.hold) return; if (this.since > 12e5) this.hold = 45e3; this.q--; this.calm = this.since = 0; }

  /* side: slides the picture left or right, to leave room for a panel */
  camera(eye, target, fov, side = 0, up = 0) { const f = V.norm(V.sub(target, eye)), r = V.norm(V.cross(f, [0, 1, 0])), u = V.cross(r, f), asp = this.canvas.clientWidth / Math.max(1, this.canvas.clientHeight); this.eye = eye; this.f = f; this.r = r; this.u = u; this.tan = [Math.tan(fov / 2) * asp, Math.tan(fov / 2)]; this.side = [side, up]; const P = perspective(fov, asp, .4, 900); P[8] = -side; P[9] = -up; this.vp = mul4(P, lookAt(eye, r, u, f)); }
  /* where a point of the city is on the page, or null when it is behind the camera */
  project(p) { const m = this.vp, w = m[3] * p[0] + m[7] * p[1] + m[11] * p[2] + m[15]; if (w < .5) return null; return { x: ((m[0] * p[0] + m[4] * p[1] + m[8] * p[2] + m[12]) / w * .5 + .5) * this.canvas.clientWidth, y: (.5 - (m[1] * p[0] + m[5] * p[1] + m[9] * p[2] + m[13]) / w * .5) * this.canvas.clientHeight, w }; }

  use(p) { const gl = this.gl, u = p.u, s = this.f0; gl.useProgram(p.p); if (u.u_vp) gl.uniformMatrix4fv(u.u_vp, false, this.vp); if (u.u_time) gl.uniform1f(u.u_time, s.time); if (u.u_flip) gl.uniform1f(u.u_flip, this.flip); if (u.u_eye) gl.uniform3fv(u.u_eye, this.eye); if (u.u_threat) gl.uniform1f(u.u_threat, s.threat); if (u.u_safe) gl.uniform1f(u.u_safe, s.safe); if (u.u_cut) gl.uniform1f(u.u_cut, s.cut); if (u.u_lp) { gl.uniform4fv(u.u_lp, this.lp); gl.uniform4fv(u.u_lc, this.lc); } if (u.u_pp) { gl.uniform4fv(u.u_pp, this.pp); gl.uniform4fv(u.u_pc, this.pc); } return u; }
  objects(ground) { const gl = this.gl; for (const k in this.groups) { const g = this.groups[k]; if (g.ground !== ground || !g.n || (this.flip < 0 && k === 'rock')) continue; gl.bindVertexArray(g.mesh.vao); gl.drawElementsInstanced(gl.TRIANGLES, g.mesh.n, gl.UNSIGNED_SHORT, 0, g.n); } }
  glow(h) { const gl = this.gl; gl.enable(gl.BLEND); gl.blendFunc(gl.ONE, gl.ONE); gl.depthMask(false); gl.disable(gl.CULL_FACE);
    if (this.f0.cut < .999) { this.use(this.p.bridge); gl.bindVertexArray(this.bridge.vao); gl.drawArrays(gl.TRIANGLES, 0, this.bridge.n); }
    if (this.flip > 0) { let u = this.use(this.p.net); gl.uniform1f(u.u_px, h * .9); gl.bindVertexArray(this.net.vao); gl.drawArrays(gl.POINTS, 0, this.net.n); }
    let u = this.use(this.p.dome); gl.bindVertexArray(this.domeMesh.vao); for (const d of this.f0.domes) if (d.on > 0 && d.str > 0) { gl.uniform4f(u.u_d, d.x, d.y || 0, d.z, d.r); gl.uniform1f(u.u_hy, d.hy || 1); gl.uniform3fv(u.u_col, d.col); gl.uniform1f(u.u_on, d.on); gl.uniform1f(u.u_str, d.str); gl.uniform1f(u.u_cells, d.cells || 9); gl.uniform4fv(u.u_hit, d.hit || [0, 1, 0, 0]); gl.drawElements(gl.TRIANGLES, this.domeMesh.n, gl.UNSIGNED_SHORT, 0); }
    if (this.ribs.n) { this.use(this.p.beam); gl.bindVertexArray(this.ribs.vao); gl.drawArrays(gl.TRIANGLES, 0, this.ribs.n); }
    if (this.dots.n) { u = this.use(this.p.dot); gl.uniform1f(u.u_px, h * .9); gl.bindVertexArray(this.dots.vao); gl.drawArrays(gl.POINTS, 0, this.dots.n); }
    gl.disable(gl.BLEND); gl.depthMask(true); }

  /* f: { time, threat 0-1, safe 0-1, cut 0-1, glitch, fade, lights:[[x,y,z,reach,r,g,b]], rings:[[x,z,radius,width,r,g,b,strength]], domes:[] } */
  draw(f) { const gl = this.gl; this.size(); this.f0 = f; this.lp.fill(0); this.lc.fill(0); this.pp.fill(0); this.pc.fill(0);
    f.lights.slice(0, 10).forEach((l, i) => { this.lp.set(l.slice(0, 4), i * 4); this.lc.set(l.slice(4, 7), i * 4); }); f.rings.slice(0, 4).forEach((l, i) => { this.pp.set(l.slice(0, 4), i * 4); this.pc.set(l.slice(4, 8), i * 4); });
    for (const k in this.groups) { const g = this.groups[k]; gl.bindBuffer(gl.ARRAY_BUFFER, g.buf); gl.bufferSubData(gl.ARRAY_BUFFER, 0, g.data, 0, g.n * STRIDE); }
    for (const [s, w] of [[this.dots, 8], [this.ribs, 10]]) if (s.n) { gl.bindBuffer(gl.ARRAY_BUFFER, s.buf); gl.bufferSubData(gl.ARRAY_BUFFER, 0, s.data, 0, s.n * w); }
    gl.enable(gl.DEPTH_TEST); gl.depthFunc(gl.LEQUAL); gl.enable(gl.CULL_FACE); let u;
    const cars = () => { if (f.nocars) return; this.use(this.p.car); gl.bindVertexArray(this.cars.m.vao); gl.drawElementsInstanced(gl.TRIANGLES, this.cars.m.n, gl.UNSIGNED_SHORT, 0, this.cars.n); };
    if (this.refl) { gl.bindFramebuffer(gl.FRAMEBUFFER, this.refl.f); gl.viewport(0, 0, this.refl.w, this.refl.h); gl.clearColor(.010 + f.threat * .03, .016, .036, 1); gl.clear(gl.COLOR_BUFFER_BIT | gl.DEPTH_BUFFER_BIT); this.flip = -1; gl.frontFace(gl.CW); this.use(this.p.solid); this.objects(false); cars(); this.glow(this.refl.h); gl.frontFace(gl.CCW); gl.enable(gl.CULL_FACE); }
    this.flip = 1; const t = this.ms || this.scene; gl.bindFramebuffer(gl.FRAMEBUFFER, t.f); gl.viewport(0, 0, this.w, this.h); gl.clear(gl.DEPTH_BUFFER_BIT);
    gl.depthMask(false); gl.disable(gl.CULL_FACE); u = this.use(this.p.sky); gl.uniform3fv(u.u_f, this.f); gl.uniform3fv(u.u_r, this.r); gl.uniform3fv(u.u_u, this.u); gl.uniform2fv(u.u_tan, this.tan); gl.uniform2fv(u.u_side, this.side); gl.bindVertexArray(this.empty); gl.drawArrays(gl.TRIANGLES, 0, 3); gl.depthMask(true); gl.enable(gl.CULL_FACE);
    this.use(this.p.solid); this.objects(false); cars();
    u = this.use(this.p.ground); gl.uniform2f(u.u_res, this.w, this.h); gl.uniform1f(u.u_mirror, this.refl ? 1 : 0); gl.activeTexture(gl.TEXTURE0); gl.bindTexture(gl.TEXTURE_2D, this.refl ? this.refl.t : null); gl.uniform1i(u.u_refl, 0); this.objects(true); this.glow(this.h);
    if (this.ms) { gl.bindFramebuffer(gl.READ_FRAMEBUFFER, this.ms.f); gl.bindFramebuffer(gl.DRAW_FRAMEBUFFER, this.scene.f); gl.blitFramebuffer(0, 0, this.w, this.h, 0, 0, this.w, this.h, gl.COLOR_BUFFER_BIT, gl.NEAREST); }
    gl.disable(gl.DEPTH_TEST); gl.disable(gl.CULL_FACE); gl.bindVertexArray(this.empty); const pass = (dst, src) => { gl.bindFramebuffer(gl.FRAMEBUFFER, dst ? dst.f : null); gl.viewport(0, 0, dst ? dst.w : this.w, dst ? dst.h : this.h); gl.activeTexture(gl.TEXTURE0); gl.bindTexture(gl.TEXTURE_2D, src.t); };
    let from = this.scene; u = this.use(this.p.down); gl.uniform1i(u.u_t, 0); this.blooms.forEach((b, i) => { pass(b, from); gl.uniform2f(u.u_px, 1 / from.w, 1 / from.h); gl.uniform1f(u.u_first, i ? 0 : 1); gl.drawArrays(gl.TRIANGLES, 0, 3); from = b; });
    u = this.use(this.p.up); gl.uniform1i(u.u_t, 0); gl.enable(gl.BLEND); gl.blendFunc(gl.ONE, gl.ONE); for (let i = this.blooms.length - 1; i > 0; i--) { pass(this.blooms[i - 1], this.blooms[i]); gl.uniform2f(u.u_px, 1 / this.blooms[i].w, 1 / this.blooms[i].h); gl.drawArrays(gl.TRIANGLES, 0, 3); } gl.disable(gl.BLEND);
    pass(null, this.scene); u = this.use(this.p.final); gl.uniform1i(u.u_t, 0); gl.uniform1i(u.u_b, 1); gl.activeTexture(gl.TEXTURE1); gl.bindTexture(gl.TEXTURE_2D, this.blooms[0].t); gl.uniform1f(u.u_glitch, f.glitch || 0); gl.uniform1f(u.u_fade, f.fade ?? 1); gl.drawArrays(gl.TRIANGLES, 0, 3); gl.activeTexture(gl.TEXTURE0); }
};
VC.pack = o => [o.x, o.y || 0, o.z, o.rot || 0, o.sx, o.sy, o.sz, o.seed || 0, ...(o.col || [1, 1, 1]), o.kind || 0, ...(o.st || [0, 0, 0, 0])];
VC.shape = n => ({ box: Shapes.box, pillar: () => Shapes.tube(20, 1), taper: () => Shapes.tube(20, .8), roof: () => Shapes.tube(4, 0), tree: () => Shapes.tube(7, 0), ball: () => Shapes.ball(20, 12), ring: () => Shapes.torus(72, 8, .035), rim: () => Shapes.torus(120, 6, .0022), gem: Shapes.gem, virus: Shapes.virus, disc: () => Shapes.disc(57, 96), rock: () => Shapes.rock(57, 46) })[n]();
