/* VYREX World: the drawing. A small planet in space with a city on top of it. Raw WebGL 2, no
   library and no download, so the show runs with the network cable out (D-044, D-081).

   Everything is planned on a flat map (x, height, z in metres) and bent over the planet by the
   graphics card, so the rest of the code never has to think about a sphere.

   One frame:
     1. space, planet, city, the VYREX tower      -> a high-range picture
     2. the attackers: tubes along a moving spine, dark glass with light at the edges
     3. light: sparks, clouds of points, beams, shields
     4. glow over six sizes, shock waves, film colours -> the screen */
'use strict';
(() => {
const { V, clamp } = VC, TAU = Math.PI * 2, PIECES = s => s.replace('es\n', 'es\n#define PIECES\n');
const R = 720, CITY = 300, GRID = 17, NL = 14, ND = 12, NR = 8, NZ = 4, NK = 8, NJ = 52, WORDS = 32, SEG = 32, ROWS = 112, STATE = 64;
VC.PLANET = { R, CITY, GRID, SEG };
/* the words on the signs of the city; the first five run round in bands, the
   last twelve are what the attackers write on the screens of the city */
VC.SIGNS = ['HACKED  \u2022  ', 'VYREX  \u2022  ', 'LOCKED  \u2022  ', 'POWER  \u2022  ', 'STOP  \u2022  ', 'BANK', 'HOSPITAL', 'SCHOOL', 'LIBRARY', 'SHOP', 'POST', 'METRO', 'CAFE', 'DATA', 'CITY HALL', 'CINEMA',
  'FILES LOCKED', 'COPY  COPY  COPY', 'FREE GIFT', 'PASSWORDS', 'YOU WON', 'OBEY', 'ALL IS WELL', 'POWER 100%', 'ALL RECORDS', 'HACKED', 'DELETED', 'WRONG KEY'];
/* which row is the message of which attack */
VC.SAYS = Object.fromEntries('ransom worm trojan thief phish remote hidden miner data web wipe guess'.split(' ').map((k, i) => [k, 16 + i]));

/* ---------------------------------------------------------------- turning things */
const Q = VC.Q = {
  id: [0, 0, 0, 1], axis: (a, t) => { const s = Math.sin(t / 2), n = V.norm(a); return [n[0] * s, n[1] * s, n[2] * s, Math.cos(t / 2)]; }, yaw: t => [0, Math.sin(t / 2), 0, Math.cos(t / 2)],
  mul: (a, b) => [a[3] * b[0] + a[0] * b[3] + a[1] * b[2] - a[2] * b[1], a[3] * b[1] - a[0] * b[2] + a[1] * b[3] + a[2] * b[0], a[3] * b[2] + a[0] * b[1] - a[1] * b[0] + a[2] * b[3], a[3] * b[3] - a[0] * b[0] - a[1] * b[1] - a[2] * b[2]],
  turn: (q, v) => { const x = q[1] * v[2] - q[2] * v[1] + q[3] * v[0], y = q[2] * v[0] - q[0] * v[2] + q[3] * v[1], z = q[0] * v[1] - q[1] * v[0] + q[3] * v[2]; return [v[0] + 2 * (q[1] * z - q[2] * y), v[1] + 2 * (q[2] * x - q[0] * z), v[2] + 2 * (q[0] * y - q[1] * x)]; },
  /* turns "up" into the direction d */
  up: d => { const n = V.norm(d); if (n[1] < -.9999) return [1, 0, 0, 0]; const q = [n[2], 0, -n[0], 1 + n[1]], l = Math.hypot(...q); return q.map(x => x / l); },
};
/* from the flat map to space: the same sum as bend() in the shaders */
/* and back: a place in space on the flat map */
VC.flat = p => { const y = p[1] + R, l = Math.hypot(p[0], y, p[2]), s = Math.hypot(p[0], p[2]), a = Math.atan2(s, y), k = s > 1e-3 ? a * R / s : 1; return [p[0] * k, l - R, p[2] * k]; };
/* the direction "up" at a place of the map */
VC.upAt = p => { const s = Math.hypot(p[0], p[2]), a = s / R, k = s > 1e-3 ? Math.sin(a) / s : 0; return [p[0] * k, Math.cos(a), p[2] * k]; };
const bend = VC.bend = p => { const s = Math.hypot(p[0], p[2]), a = s / R, h = R + p[1], k = s > 1e-3 ? Math.sin(a) * h / s : h / R; return [p[0] * k, Math.cos(a) * h - R, p[2] * k]; };

/* ---------------------------------------------------------------- shaders */
const HEAD = `#version 300 es
precision highp float; precision highp int; precision highp sampler2D;
#define R ${R}.
#define CITY ${CITY}.
#define PI 3.14159265
uniform mat4 u_vp; uniform vec3 u_eye; uniform float u_time,u_flip; uniform vec4 u_fog; uniform vec2 u_ray;
/* haze near the ground; the fourth number of a pixel is its distance, for the lens at the end */
float clr(float d,float h){return exp(-d*u_fog.a*exp(-max(h,0.)/60.));}
vec4 put(vec3 c,vec3 w,float h){float d=length(w-u_eye);return vec4(mix(u_fog.rgb,c,clr(d,h)),d);}
/* VYREX vision: inside a circle round the tower the city is a blueprint. xr = how much, xf = the front that runs outwards */
float xr(vec2 p){return u_ray.y*(1.-smoothstep(u_ray.x-12.,u_ray.x,length(p)));}
/* places without light. u_zn: x, z and from which distance to which distance; u_za: how dark, how ragged the edge is, 1 = an
   attacker writes on the screens there, how much of the traffic waits. x: how dark, y: the light that comes back, z: message */
uniform vec4 u_zn[${NZ}],u_za[${NZ}];
vec3 dark(vec2 p,float h){vec3 o=vec3(0.);for(int i=0;i<${NZ};i++){vec4 a=u_za[i],z=u_zn[i];if(a.x<=0.)continue;float d=length(p-z.xy)+(h-.5)*a.y,k=smoothstep(z.w+1.,z.w-3.,d)*smoothstep(z.z-3.,z.z+1.,d),q=d-z.z;o.x=max(o.x,a.x*k);o.z=max(o.z,a.z*k);o.y=max(o.y,step(.5,z.z)*step(d,z.w+4.)*exp(-q*q/60.));}return o;}
float xf(vec2 p){float d=length(p)-u_ray.x;return u_ray.y*exp(-d*d/50.);}
`;
const BEND = `
vec3 bend(vec3 p){float s=length(p.xz),a=s/R,h=R+p.y*u_flip;vec2 d=s>1e-3?p.xz/s:vec2(0.);float k=sin(a)*h;return vec3(d.x*k,cos(a)*h-R,d.y*k);}
mat3 frame(vec3 p){float s=length(p.xz),a=s/R;vec2 d=s>1e-3?p.xz/s:vec2(0.,1.);float c=cos(a),n=sin(a);vec3 up=vec3(d.x*n,c,d.y*n),es=vec3(d.x*c,-n,d.y*c),et=vec3(-d.y,0.,d.x);return mat3(d.x*es-d.y*et,up,d.y*es+d.x*et);}
vec3 qr(vec4 q,vec3 v){return v+2.*cross(q.xyz,cross(q.xyz,v)+q.w*v);}
float hs(float p){p=fract(p*.1031);p*=p+33.33;p*=p+p;return fract(p);}
`;
const NOISE = `
float h11(float p){p=fract(p*.1031);p*=p+33.33;p*=p+p;return fract(p);}
float h21(vec2 p){vec3 q=fract(vec3(p.xyx)*.1031);q+=dot(q,q.yzx+33.33);return fract((q.x+q.y)*q.z);}
float noise(vec2 p){vec2 i=floor(p),f=fract(p);f=f*f*(3.-2.*f);return mix(mix(h21(i),h21(i+vec2(1,0)),f.x),mix(h21(i+vec2(0,1)),h21(i+vec2(1,1)),f.x),f.y);}
float fbm(vec2 p){float a=.5,s=0.;for(int i=0;i<4;i++){s+=a*noise(p);p=mat2(1.6,1.2,-1.2,1.6)*p;a*=.5;}return s;}
float line(float d,float w,float f){return 1.-smoothstep(w,w+f,d);}
`;
/* sun: how far the morning is; threat: how red the night is; vk: the VYREX look (dark blue, only danger is red) */
const LIGHT = `
uniform vec4 u_lp[${NL}]; uniform vec3 u_lc[${NL}]; uniform vec4 u_rg[${NR}],u_rc[${NR}]; uniform vec3 u_sun; uniform float u_dawn,u_gold,u_threat,u_pulse;
/* light of the attackers and of the tower on a place of the map; g = how shiny */
vec3 lamps(vec3 p,vec3 n,vec3 e,float g){vec3 s=vec3(0);for(int i=0;i<${NL};i++){float r=u_lp[i].w;if(r<=0.)break;vec3 d=u_lp[i].xyz-p;float l=length(d);if(l>r)continue;d/=l;float a=1.-l/r;a*=a;float nl=max(dot(n,d),0.);s+=u_lc[i]*a*(.18+.82*nl+g*pow(max(dot(n,normalize(d+e)),0.),42.)*5.);}return s;}
vec3 rings(vec2 p){vec3 s=vec3(0);for(int i=0;i<${NR};i++){if(u_rc[i].a<=0.)continue;float d=length(p-u_rg[i].xy)-u_rg[i].z,w=u_rg[i].w;s+=u_rc[i].rgb*u_rc[i].a*(exp(-d*d/(w*w))+(d<0.?exp(d/(w*6.))*.22:0.));}return s;}
float line_(float d,float w,float f){return 1.-smoothstep(w,w+f,d);}
/* u_gold: the sunrise at the end; the light moves over the round city, first over the side where the sun is */
vec3 day(vec3 n){float d=dot(n,u_sun);return vec3(1.35,.78,.42)*max(d,0.)*u_dawn+vec3(.10,.09,.16)*u_dawn+vec3(2.5,1.30,.52)*smoothstep(-.03,.42,d)*u_gold;}
vec3 air(vec3 c,vec3 w,vec3 n,vec3 e){float f=pow(1.-max(dot(n,e),0.),4.);return c+mix(vec3(.05,.20,.50),vec3(.62,.12,.10),u_threat*.65)*f*(.55+.8*u_dawn);}
`;

/* ---- space: stars, a nebula, the thin blue air of the planet, the sun behind it */
const VS_FULL = `#version 300 es
precision highp float; out vec2 v; void main(){ v=vec2((gl_VertexID<<1)&2,gl_VertexID&2); gl_Position=vec4(v*2.-1.,1.,1.); }`;
const FS_SPACE = HEAD + NOISE + `
in vec2 v; uniform vec3 u_f,u_r,u_u,u_sun; uniform vec2 u_tan; uniform float u_dawn,u_gold,u_threat,u_pulse,u_aurora; out vec4 o;
float stars(vec3 d,float n,float k){vec3 a=abs(d);vec2 q;float f;if(a.x>a.y&&a.x>a.z){q=d.yz/a.x;f=d.x>0.?1.:2.;}else if(a.y>a.z){q=d.xz/a.y;f=d.y>0.?3.:4.;}else{q=d.xy/a.z;f=d.z>0.?5.:6.;}q*=n;vec2 i=floor(q),p=fract(q)-.5;float h=h21(i+f*71.);if(h<k)return 0.;vec2 c=(vec2(h21(i+3.1),h21(i+7.7))-.5)*.6;float m=(h-k)/(1.-k);return exp(-dot(p-c,p-c)*mix(260.,60.,m*m))*(.25+2.6*m*m*m)*(.7+.3*sin(u_time*(1.+3.*m)+h*900.));}
void main(){
  vec2 q=v*2.-1.; vec3 d=normalize(u_f+u_r*q.x*u_tan.x+u_u*q.y*u_tan.y),C=vec3(0.,-R,0.),oc=C-u_eye; float t=dot(oc,d),b=sqrt(max(dot(oc,oc)-t*t,0.)),lim=b-R,far=length(oc),rim=smoothstep(0.,max(sqrt(max(1.-R*R/(far*far),0.)),.05),t/far);
  vec2 g=vec2(atan(d.x,-d.z),d.y); float n1=fbm(g*vec2(2.2,3.4)+vec2(u_time*.004,3.)),n2=fbm(g*vec2(4.6,7.)+n1*1.7-u_time*.006),n3=fbm(g*9.+n2*2.);
  vec3 c=vec3(.0035,.0055,.013); c+=mix(vec3(.020,.045,.12),vec3(.16,.022,.035),clamp(u_threat*1.05,0.,1.))*pow(n1,2.4)*n2*2.5; c+=mix(vec3(.075,.022,.12),vec3(.18,.05,.02),u_threat)*pow(n2,3.2)*n3*1.9;
  float dust=smoothstep(.35,.75,n3*n1*2.2); c*=1.-dust*.5; float s=stars(d,150.,.985)+stars(d,70.,.988)*1.3; c+=vec3(.75,.88,1.)*s*(1.-dust*.6)*(1.-u_dawn*.55);
  /* northern light over the rim while the planet is safe */
  float au=exp(-pow((lim-44.-22.*noise(vec2(g.x*5.,u_time*.12)))/26.,2.))*(.35+.65*noise(vec2(g.x*22.+u_time*.25,u_time*.05)))*rim; c+=mix(vec3(.05,.75,.55),vec3(.20,.35,1.),noise(vec2(g.x*3.,2.)))*au*u_aurora*.55;
  float gl=lim>0.?exp(-lim/16.)*.9+exp(-lim/70.)*.22:exp(lim/4.); vec3 ac=mix(vec3(.08,.36,.95),vec3(1.,.16,.10),clamp(u_threat*.9,0.,1.)); c+=ac*gl*(.42+.10*sin(u_time*.7))*rim;
  float sd=max(dot(d,u_sun),0.),hide=smoothstep(-2.,5.,lim); c+=u_dawn*(vec3(1.,.36,.26)*pow(sd,7.)*.20+vec3(1.,.50,.20)*(pow(sd,26.)*.22+pow(sd,160.)*.6)+vec3(3.4,2.7,1.9)*pow(sd,2600.)*6.*hide+vec3(1.3,.62,.25)*exp(-max(lim,0.)/9.)*pow(sd,5.)*1.5);
  /* the sunrise at the end: fire at the edge of the world, violet above it, deep blue on top, and thin clouds that are lit from below */
  if(u_gold>.002){ float hi=smoothstep(1.2,1.6,far/R),e=dot(d,normalize(u_eye-C)),k=clamp((asin(clamp(e,-1.,1.))+acos(clamp(R/far,0.,1.))-.30*(1.-hi))/mix(.58,.62,hi),0.,1.),q=sd*sd; vec3 y=mix(vec3(.62,.19,.050),vec3(.125,.040,.118),smoothstep(0.,.42,k)); y=mix(y,vec3(.007,.022,.085),smoothstep(.26,.86,k)); y*=mix(.30,1.,q); y+=vec3(1.0,.40,.10)*exp(-k*9.)*q*q*q+vec3(1.3,.52,.17)*pow(sd,30.)*.50;
    float cn=fbm(vec2(g.x*2.6+u_time*.004,e*26.+g.x*1.7)+n1*.9),cl=smoothstep(.47,.74,cn)*smoothstep(.04,.22,k)*(1.-smoothstep(.55,1.,k)),ed=smoothstep(.47,.56,cn)*(1.-smoothstep(.56,.72,cn)); y=mix(y,mix(vec3(.075,.030,.085),vec3(1.25,.42,.14)*mix(.18,1.,q*q),ed*.85),cl*.72);
    y+=vec3(.75,.88,1.)*s*smoothstep(.55,1.,k)*.8; float ds=smoothstep(.99885,.99905,sd); y+=vec3(11.,8.,4.6)*ds*hide+vec3(2.4,1.15,.42)*(pow(sd,700.)*.9+pow(sd,140.)*.30)*hide; c=mix(c,y,u_gold); }
  float hz=exp(-max(dot(d,normalize(u_eye-C)),0.)*7.)*clamp(u_fog.a*190.,0.,.92)*(1.-.88*u_gold); c=mix(c,u_fog.rgb*1.15,hz); o=vec4(c,3000.); }`;

/* ---- the ground: streets, the twelve districts, and the dark rest of the planet with its far cities */
const VS_LAND = HEAD + BEND + `layout(location=0) in vec2 a; out vec3 v_f,v_w,v_n; void main(){ v_f=vec3(a.x,0.,a.y); v_w=bend(v_f); v_n=frame(v_f)[1]; gl_Position=u_vp*vec4(v_w,1.); }`;
const FS_LAND = HEAD + NOISE + LIGHT + BEND + `
in vec3 v_f,v_w,v_n; uniform sampler2D u_soft; uniform vec4 u_dp[${ND}],u_dc[${ND}],u_ck[${NK}]; uniform vec3 u_cc[${NK}]; uniform float u_net; uniform int u_pass; out vec4 o;
vec2 h22(vec2 p){return vec2(h21(p),h21(p+37.7));}
/* broken ground: x how far the next crack is, y the number of the piece */
vec2 crack(vec2 x){vec2 n=floor(x),f=fract(x),g0=vec2(0.),r0=vec2(0.);float m=8.;for(int j=-1;j<=1;j++)for(int i=-1;i<=1;i++){vec2 g=vec2(i,j),r=g+h22(n+g)-f;float d=dot(r,r);if(d<m){m=d;r0=r;g0=g;}}m=8.;for(int j=-1;j<=1;j++)for(int i=-1;i<=1;i++){vec2 g=g0+vec2(i,j),r=g+h22(n+g)-f,q=r-r0;if(dot(q,q)>1e-5)m=min(m,dot(.5*(r0+r),normalize(q)));}return vec2(m,h21(n+g0+3.3));}
void main(){
  vec2 p=v_f.xz; float r=length(p),w=max(fwidth(p.x),fwidth(p.y)); vec3 N=normalize(v_n),E=normalize(u_eye-v_w); mat3 F=frame(v_f); vec3 ef=transpose(F)*E;
  float in_=1.-smoothstep(CITY-1.,CITY+w,r),far=smoothstep(1.5,5.,w); vec4 so=texture(u_soft,p/${CITY * 2 + 40}.+.5); so*=in_; vec3 dn=in_>0.?dark(p,h21(floor(p/${GRID}.+.5))):vec3(0.); float lit=1.-dn.x*.92;
  vec2 g=abs(fract(p/${GRID}.+.5)-.5)*${GRID}.; float road=max(line(g.x,1.9,w),line(g.y,1.9,w))*in_*step(40.,r);
  float n=noise(p*.5),wet=.5+.5*noise(p*.11); vec3 al=mix(vec3(.040,.046,.062),vec3(.020,.023,.032),road)*(.7+.6*n);
  vec3 nf=normalize(vec3((noise(p*.9)-.5)*.10,1.,(noise(p*.9+7.)-.5)*.10)); vec3 c=al*(.06+lamps(v_f,nf,ef,.55*wet)*1.6)*(1.-.62*so.r)+al*day(N)*1.4;
  /* wet streets: first pass, how much of the mirrored city is seen here */
  if(u_pass==1){ float pd=smoothstep(.34,.66,noise(p*.13+3.)*.65+noise(p*.41)*.35),f=pow(1.-max(dot(N,E),0.),2.6),d=length(v_w-u_eye); o=vec4(vec3(.86,.94,1.)*mix(.22,1.,pd)*(.16+.84*f)*in_*exp(-d/260.)*(1.-so.r*.4),1.); return; }
  /* light from windows on the streets */
  c+=(vec3(.16,.30,.52)*so.g+vec3(.55,.27,.10)*so.b)*(.13+.12*road)*in_*lit*(1.+3.*dn.y)+vec3(.06,.34,.55)*dn.y*(.25+road)*in_;
  float gl=max(line(g.x,.12,w*1.2),line(g.y,.12,w*1.2))*in_*step(44.,r); c+=vec3(.05,.24,.40)*gl*mix(.8,.25,far)*lit*(1.+2.5*dn.y);
  /* ring roads with running light */
  float an=atan(p.y,p.x); for(int i=0;i<3;i++){ float q=i==0?46.:i==1?190.:CITY-3.,l=line(abs(r-q),.55,w*1.2),k=pow(.5+.5*sin(an*(i==0?3.:i==1?7.:12.)+(i==1?-1.:1.)*u_time*(i==0?1.4:.6)),6.); c+=vec3(.10,.62,.95)*l*(.35+1.8*k)*(i==2?1.5:1.)*lit; }
  /* the square round the tower */
  if(r<46.){ float q=abs(fract(r*.16-u_time*.22)-.5),h=line(abs(fract(an*3.8197)-.5),.012,.02)*step(14.,r); c+=vec3(.06,.55,.85)*(line(q,.03,.05+w*.16)*.8+h*.5)*(1.-r/60.)*(1.+u_pulse*2.); }
  /* where an attacker stands or comes through, the street is broken and its light shines out of the cracks */
  { vec2 vc=vec2(-1.); for(int i=0;i<${NK};i++){ vec4 k=u_ck[i]; if(k.w<=.01) continue; float l=length(p-k.xy)/k.z; if(l>=1.) continue; if(vc.x<0.) vc=crack(p*.17+(vec2(noise(p*.21),noise(p*.21+9.))-.5)*1.1); float e=1.-l,ww=.012+.12*e*e,q=line(vc.x,ww*k.w,w*.17+.02)*smoothstep(0.,.30,e),be=.72+.28*sin(u_time*2.1+l*7.); c*=mix(1.,.35+1.1*vc.y,min(e*1.6,1.)*k.w); c+=(u_cc[i]*(q*1.7+exp(-vc.x*9.)*.30*e)+vec3(1.,.9,.7)*q*e*e*.8)*k.w*be; } }
  float X=xr(p)*in_; c=mix(c,vec3(.002,.005,.012)+vec3(.03,.24,.44)*gl*1.3+vec3(.01,.05,.09)*road,X)+vec3(.12,.75,1.3)*xf(p)*in_;
  /* the districts: a circle in the colour of what is happening there */
  for(int i=0;i<${ND};i++){ vec2 d=p-u_dp[i].xy; float l=length(d),q=u_dp[i].z; if(l>q*1.35||u_dc[i].a<=0.) continue; float a=atan(d.y,d.x),m=u_dp[i].w; float ring=line(abs(l-q),.8,w),dash=m>.5?step(.45,fract(a*3.8197*2.+u_time*.8)):1.,in2=line(abs(l-q+5.),.35,w)*step(.5,fract(a*3.8197-u_time*.5)); c+=u_dc[i].rgb*u_dc[i].a*(ring*(.5+dash*1.3)+in2*.8+smoothstep(q,0.,l)*.050+exp(-pow((l-q)/5.,2.))*.12); }
  /* the rest of the world: dark sea, land with far cities, and the cables between them */
  if(in_<1.){ float out_=1.-in_,k=fbm(p*.0052+9.),land=smoothstep(.50,.56,k); vec3 sea=vec3(.004,.010,.022)+vec3(.02,.06,.12)*pow(noise(p*.05+u_time*.04),4.); vec3 ld=vec3(.010,.013,.018); vec2 cp=p/5.5,ci=floor(cp); float h=h21(ci),cl=smoothstep(.42,.72,fbm(p*.021+3.))*land; float pt=step(1.-.55*cl,h)*exp(-dot(fract(cp)-.5,fract(cp)-.5)*14.); vec3 e=mix(sea,ld,land)+mix(vec3(1.,.55,.22),vec3(.35,.75,1.),step(.6,h21(ci+5.)))*pt*1.15*mix(1.,.45,far); e+=vec3(.05,.22,.36)*line(abs(k-.53),.0012,fwidth(k)*1.5)*.9; float gx=line(abs(fract(an*5.7296)-.5),.004,fwidth(an)*6.+.001)+line(abs(fract(r/70.)-.5)*70.,.25,w); e+=vec3(.02,.10,.17)*min(gx,1.)*.55; e+=al*lamps(v_f,vec3(0,1,0),ef,.8)*1.1+vec3(.05,.045,.05)*day(N); c=mix(c,e,out_); c+=vec3(.10,.55,.95)*exp(-max(r-CITY,0.)/9.)*out_*.32; }
  if(u_gold>.002){ vec3 m=normalize(N+(vec3(noise(p*.23),noise(p*.23+5.),noise(p*.23+11.))-.5)*.16); float gs=pow(max(dot(reflect(-E,m),u_sun),0.),26.); c+=vec3(2.7,1.18,.36)*gs*u_gold*mix(1.,.30+.7*road,in_)*(.55+.6*wet)*(1.-so.r*.75); }
  c+=rings(p); o=put(air(c,v_w,N,E),v_w,0.);
}`;

/* ---- buildings. State of each one: x infected, y dark, z falling to pieces, w healed; second row: x lift, y heat */
/* A building is one or more towers with cut corners. a: which corner (sign, cut) and how high, i0: place and
   size, i1: height, seed, house, look, i2: foot, top, cut corner, taper, i3: turn below, turn above, roof */
const VS_TOWN = HEAD + BEND + `layout(location=0) in vec4 a; layout(location=1) in vec4 an; layout(location=2) in vec4 i0; layout(location=3) in vec4 i1; layout(location=4) in vec4 i2; layout(location=5) in vec4 i3; layout(location=6) in float fu; uniform sampler2D u_state;
out vec3 v_f,v_w,v_n,v_l,v_ln,v_b; out vec2 v_r; flat out vec4 v_s,v_x; flat out vec3 v_z; flat out vec3 v_k; flat out vec3 v_d;
void main(){ v_d=dark(i0.xy,i1.y); int id=int(i1.z+.5); ivec2 c=ivec2(id%${STATE},(id/${STATE})*2); v_s=texelFetch(u_state,c,0); v_x=texelFetch(u_state,c+ivec2(0,1),0);
  vec2 hf=i0.zw*.5; float C=min(i2.z,min(hf.x,hf.y)*.98),y=an.x; vec3 p=vec3(a.x*(hf.x-a.z*C),y*i1.x,a.y*(hf.y-a.w*C)); v_ln=an.yzw; v_b=vec3(fu,y*2.-1.,abs(an.y)>.1&&abs(an.w)>.1?C*.7071:abs(an.y)>.5?hf.y-C:hf.x-C); v_r=p.xz/hf; v_l=p+vec3(0.,i2.x,0.); v_z=vec3(i1.y,i2.y,i1.w); v_k=vec3(i3.z,C,i3.w);
  if(i2.x<.1&&y<.01){ v_l.y=-9.; p.y=-9.; } vec3 q=p; q.xz*=mix(1.,i2.w,y); float hq=sin(clamp((i2.x+p.y)/max(i2.y,1.),0.,1.)*PI),sq=v_x.w*hq; q.xz*=1.-.24*sq; float w=mix(i3.x,i3.y,y)+sq*.30*sin(u_time*1.5),cw=cos(w),sw=sin(w); mat2 T=mat2(cw,sw,-sw,cw); q.xz=T*q.xz; vec3 n=v_ln; n.xz=T*n.xz;
  v_f=vec3(i0.x+q.x,i2.x+q.y+v_x.x,i0.y+q.z); if(v_s.x>.05&&v_s.x<.98){ float t=floor(u_time*9.); v_f.x+=(hs(t+i1.z)-.5)*1.6*step(.7,hs(t*1.7+i1.z*3.)); }
  mat3 F=frame(vec3(i0.x,0.,i0.y)); vec3 o=vec3(i0.x,0.,i0.y); v_w=bend(o)+F*((v_f-o)*vec3(1.,u_flip,1.)); v_n=F*n; gl_Position=u_vp*vec4(v_w,1.);
#ifdef PIECES
  if(v_s.z<=.004) gl_Position=vec4(2.,2.,2.,1.);
#else
  if(v_s.z>.004) gl_Position=vec4(2.,2.,2.,1.);
#endif
}`;
/* looks: 0 small house, 1 glass, 2 glass with light on its corners, 3 mast, 4 a rack of servers, 5 a core of light */
const FS_TOWN = HEAD + NOISE + LIGHT + BEND + `
in vec3 v_f,v_w,v_n,v_l,v_ln,v_b; in vec2 v_r; flat in vec4 v_s,v_x; flat in vec3 v_z; flat in vec3 v_k; flat in vec3 v_d; out vec4 o;
/* the room behind a window: f place in the window, d the look of the visitor (along, up, in) */
vec3 room(vec2 f,vec3 d,float r,vec3 lamp,vec3 scr){ vec3 S=vec3(2.5,3.3,3.6),p=vec3(f*S.xy,0.); d.z=max(d.z,.04); d.xy+=vec2(1e-4); vec3 t=vec3(((d.x>0.?S.x:0.)-p.x)/d.x,((d.y>0.?S.y:0.)-p.y)/d.y,S.z/d.z); float m=min(t.x,min(t.y,t.z)); vec3 h=(p+d*m)/S,c;
  if(m==t.z){ vec2 q=(h.xy-vec2(.14,.30))/vec2(.72,.42); float in_=step(0.,q.x)*step(q.x,1.)*step(0.,q.y)*step(q.y,1.); vec2 k=vec2(fract(q.x*3.),q.y); float s=step(.08,k.x)*step(k.x,.92)*in_,l=step(.45,h21(vec2(floor(q.y*7.),floor(q.x*3.)+r*70.+floor(u_time*(.5+r)))))*step(.2,fract(q.y*7.)); c=lamp*.30+scr*s*(.35+.9*l); }
  else if(m==t.y) c=d.y>0.?lamp*(.45+2.4*step(abs(h.x-.5),.10)*step(.15,h.z)*step(h.z,.85)):lamp*.20+scr*.10; else c=lamp*(.34+.10*step(.5,fract(h.z*4.)));
  return c*(1.-.45*h.z); }
void main(){
  float seed=v_z.x,H=v_z.y,hh=clamp(v_l.y/H,0.,1.); int st=int(v_z.z+.5),rk=int(v_k.x+.5); mat3 FR=frame(v_f); vec3 N=normalize(v_n),E=normalize(u_eye-v_w),el=transpose(FR)*E,nl=transpose(FR)*N,em=vec3(0),c; bool side=abs(v_ln.y)<.5,corner=side&&abs(v_ln.x)>.1&&abs(v_ln.z)>.1&&v_k.y<1.5; float inf=v_s.x,dk=max(v_s.y,v_d.x*(1.-.55*v_s.x)),ds=v_s.z,heal=v_s.w,hot=v_x.y,back=v_d.y;
  
#ifdef PIECES
  if(ds>.004){ vec3 q=floor(v_l*.42+.01); float n=h21(q.xy+q.z*7.3+seed*50.)*.62+(1.-hh)*.38,k=n-ds*1.04; if(k<0.) discard; em+=vec3(2.6,.62,.20)*smoothstep(.09,0.,k); }
#endif
  vec3 A=v_k.z<.5?vec3(.10,.55,1.):v_k.z<1.5?vec3(.45,.25,1.):vec3(.08,.85,.80); vec3 lm=lamps(v_f,nl,el,.5);
  float ao=mix(.30,1.,smoothstep(0.,16.,v_f.y)); c=vec3(.040,.046,.060)*(vec3(.10,.13,.20)*ao+lm*1.7*ao+day(N)*1.7);
  float fr=pow(1.-max(dot(N,E),0.),3.),u=v_ln.x*v_l.z-v_ln.z*v_l.x,front=inf*1.4-hh+(noise(vec2(u,v_l.y)*.25+seed*9.)-.5)*.35,mk=smoothstep(0.,.12,front)*step(.004,inf); c+=vec3(.03,.06,.12)*fr;
  vec3 ec=mix(mix(mix(A,vec3(2.4,.12,.10),mk),vec3(2.2,.85,.20),hot),vec3(.3,1.2,1.7),heal)*(1.-dk*.85)*(1.-.5*u_gold);
  if(st==3){ /* a mast or a pillar */ c*=1.6; em+=vec3(2.6,.18,.10)*step(H-1.2,v_l.y)*step(20.,H)*(.15+.85*step(.5,fract(u_time*.55+seed))); }
  else if(side){
    float fy=v_l.y/3.3,wy=fwidth(fy),top=line(abs(v_l.y-H+.45),.28,fwidth(v_l.y)*1.2),hw=max(v_b.z,.05),x=u/hw;
    if(st==5){ /* light that runs up through the building */ float p1=pow(fract(v_l.y*.035-u_time*.33+seed),7.),p2=pow(fract(v_l.y*.021-u_time*.21+seed*3.),12.),ln=line(abs(fract(v_l.y*.8)-.5),.10,fwidth(v_l.y*.8)); em+=ec*(.30+.35*ln+2.2*p1+2.6*p2); }
    else if(corner){ /* a groove with a thread of light */ float cr=pow(fract(v_l.y*.021-u_time*.20+seed),8.); c*=.6; em+=ec*smoothstep(.75,.35,abs(v_b.x))*(st==0?.10:st==2?.42+1.9*cr:.16+.9*cr); }
    else if(st==4){ /* a rack: two drawers on every floor, with vents, drives and small lights that work */
      float un=v_l.y/1.65,row=floor(un),y=fract(un),w=fwidth(un),near=1.-smoothstep(.22,.75,w),R1=h21(vec2(row,seed*53.)+v_ln.xz*7.),gap=1.-smoothstep(.03,.09,min(y,1.-y)),in_=step(abs(x),.93); c*=mix(1.15,1.75-1.45*gap+.35*step(.5,h21(vec2(row,seed*7.))),near); c+=vec3(.05,.07,.10)*smoothstep(.86,.93,y)*near*(.12+lm*.5)*in_;
      vec2 vd=fract(vec2(u*2.6,y*4.))-.5; float vent=step(dot(vd,vd),.085)*step(x,.05)*step(-.88,x)*step(.22,y)*step(y,.86)*step(R1,.55); c*=1.-vent*.8*near; float bx=fract(u*.9),bay=step(.07,bx)*step(bx,.93)*step(.20,y)*step(y,.84)*step(.55,R1)*in_; c*=1.+bay*.7*near;
      float li=floor(u*2.7),lx=fract(u*2.7)-.5,zone=mix(step(.22,x)*step(x,.88),in_,step(.55,R1)),spd=1.5+6.*h21(vec2(li,row+seed*9.)),on=step(.42,h21(vec2(li+row*17.+seed*31.,floor(u_time*spd)))),led=smoothstep(.30,.16,length(vec2(lx,(y-(R1<.55?.52:.30))*1.65*2.7)))*zone,k=h21(vec2(li*3.,row+seed*5.));
      vec3 lc=k<.62?A*1.5:k<.86?vec3(.15,1.5,.65):vec3(1.7,.95,.25); lc=mix(mix(mix(lc,vec3(2.6,.12,.08),mk),vec3(2.4,.8,.15),hot),vec3(.3,1.2,1.7),heal); float bar=step(.88,R1)*smoothstep(.06,.03,abs(y-.70))*in_,run=.25+1.6*pow(fract(x*.5-u_time*(.35+seed*.4)+R1*9.),5.);
      float work=.10+.22*step(.55,h21(vec2(row,floor(u_time*1.7+seed*9.)))); em+=(lc*(led*(.10+1.5*on)*near+work*zone*(1.-near)*.9)+ec*bar*run*near)*(1.-dk*(1.-.10*step(.93,k))); em+=ec*top*mix(.22,.95,smoothstep(9.,24.,H)); }
    else { vec2 g=vec2(u/2.5+.5,fy),id=floor(g),f=fract(g),w=fwidth(g); float r=h21(id+seed*91.+v_ln.xz*17.),t=h21(id*1.7+seed*13.),far=smoothstep(.5,1.3,max(w.x,w.y)),glassy=st>0?1.:0.; vec2 lo=mix(vec2(.14,.24),vec2(.045,.13),glassy),up=mix(vec2(.86,.80),vec2(.955,.95),glassy);
      vec2 b=smoothstep(lo-w,lo+w,f)*(1.-smoothstep(up-w,up+w,f)); float m=mix(b.x*b.y,.45,far),p0=.26+.30*h11(seed*7.3)+.35*step(.9,h21(vec2(id.y,seed*37.))),on=mix(step(r,p0),p0*.8,far); vec3 wc=t<.42?vec3(1.,.60,.26):t<.72?vec3(.45,.75,1.):A*1.2,win=wc*on*(.28+1.15*t*t)*(1.-.75*u_dawn);
      /* close to the camera every lit window has a room behind it, and dark ones mirror the sky */
      float near=1.-smoothstep(.05,.13,max(w.x,w.y)); if(near>.01){ vec3 tl=vec3(-nl.z,0.,nl.x)*-1.,d=vec3(dot(-el,vec3(nl.z,0.,-nl.x))*-1.,-el.y,max(dot(el,nl),.04)); vec3 rm=room(f,d,r,wc*(.25+.75*t),mix(A,vec3(.4,.9,1.2),t))*on*1.05*(1.-.6*u_dawn); win=mix(win,rm+vec3(.010,.016,.030)*(1.-on),near); vec3 rf=reflect(-el,nl); win+=vec3(.04,.07,.13)*(.15+fr*2.2)*smoothstep(-.1,.6,rf.y)*(.7+.6*noise(rf.xz*3.+rf.y*2.))*near; }
      win=mix(win,vec3(2.3,.10,.07)*(.30+.9*step(.62,h21(id+floor(u_time*3.)*.37))),mk*.92); win=mix(win,vec3(2.2,.85,.20)*(.5+.5*r),hot); win=mix(win,vec3(.25,1.05,1.5)*(.35+.9*on),heal); win*=1.-dk*(1.-.06*step(.94,r)); em+=(win+vec3(1.1,.85,.5)*back*(.25+.75*on))*m*(.55+.45*smoothstep(0.,14.,v_l.y))*(.86+.14*h21(id*3.1+seed)); c*=1.+.9*glassy*(1.-m)*(1.-far);
      float gd=smoothstep(4.2,3.6,v_l.y)*step(.35,seed); vec2 sg=vec2(fract(u/3.4),v_l.y/3.6); em+=mix(A,vec3(1.1,.7,.35),step(.5,h21(vec2(floor(u/3.4),seed*9.))))*gd*step(.12,sg.x)*step(sg.x,.88)*step(.12,sg.y)*step(sg.y,.74)*.40*(1.-far)*(1.-dk)*(1.-mk*.6); em+=ec*top*(st>0?mix(.22,.95,smoothstep(9.,24.,H)):.16); }
    em+=vec3(.25,1.05,1.5)*back*(.12+top*1.2+(corner?.8:0.)); em+=vec3(3.,.45,.16)*exp(-front*front*240.)*step(.004,inf)*(1.-step(.98,inf)); c*=1.-dk*.5;
  } else if(v_ln.y>.5){ /* roofs: a chip with pins, fans, or the fins of a cooler */
    vec2 q=v_r,aq=abs(q); float r=max(aq.x,aq.y),fw=fwidth(q.x)+fwidth(q.y),near=1.-smoothstep(.10,.34,fw),lit=1.-dk*.8; vec3 metal=c*1.5;
    if(rk==1){ float al=aq.x>aq.y?q.y:q.x,pin=step(.5,fract(al*6.5))*step(.80,r)*step(r,.96),die=step(r,.44),tr=line(abs(fract(al*5.)-.5),.07,fwidth(al*5.))*step(.46,r)*step(r,.80),go=pow(fract(r*1.1-u_time*.28+h11(floor(al*5.)+seed*40.)),7.); c=metal*(1.+.9*pin*near)+vec3(.05,.045,.03)*pin*(.2+lm)*near; em+=ec*(line(abs(r-.455),.018,fw*.8)*.85+tr*(.10+1.3*go)*near+die*(.05+.10*step(.5,h21(floor(q*14.)+floor(u_time*2.)*.3))*near)+pin*.07*near+(1.-near)*.045); }
    else if(rk==2){ vec2 n=v_l.y>9.?vec2(1.):vec2(2.),k=fract((q*.5+.5)*n)*2.-1.; float d=length(k),an=atan(k.y,k.x),bl=smoothstep(-.1,.5,sin(an*7.+d*2.4-u_time*(5.+seed*4.)))*step(d,.80)*step(.20,d); c=metal*(.55+1.2*bl*near+.8*step(.80,d)); c*=1.-.6*step(d,.80)*(1.-bl)*near; em+=ec*(line(abs(d-.86),.03,fwidth(d))*.60+smoothstep(.20,.10,d)*.35+bl*.035*near); }
    else if(rk==3){ float k=abs(fract(q.x*7.)-.5)*2.,ins=step(r,.90); c=metal*mix(1.,.35+1.7*smoothstep(.35,.8,k),ins*near); em+=ec*(ins*(1.-smoothstep(.0,.25,k))*.13*near+line(abs(r-.93),.02,fw*.8)*.35+(1.-near)*.03); }
    else { vec2 g=abs(fract(v_l.xz*.22)-.5); c+=vec3(.012,.018,.030)*step(.40,max(g.x,g.y))*near; }
    em+=ec*smoothstep(.90,.97,abs(v_b.x))*(st>0&&H>14.?.16:.035); em+=(vec3(2.,.10,.07)*inf*.13+vec3(.1,.6,.9)*heal*.15+vec3(1.4,.5,.1)*hot*.2)*lit; c*=1.-dk*.4;
  } else { c*=.3; em+=ec*.03; }
  if(u_gold>.002){ float to=max(dot(normalize(u_sun),-E),0.),rm=v_ln.y>.5?smoothstep(.86,.97,max(abs(v_r.x),abs(v_r.y))):side?line(abs(v_l.y-H+.3),.24,fwidth(v_l.y)*1.2)+.5*smoothstep(.93,1.,abs(v_b.x)):0.; em+=vec3(2.5,1.15,.36)*rm*u_gold*(.16+.95*to*to)*(.35+.65*hh); }
  c+=em+rings(v_f.xz)*(.30+.6*hh)*.8; c=air(c,v_w,N,E);
  float X=xr(v_f.xz); if(X>.003||u_ray.y>.01){ float ex=abs(v_b.x),wx=fwidth(v_b.x),wv=fwidth(v_b.y),ed=smoothstep(1.-wx*2.2-.01,1.-wx*.7,ex); if(side) ed=max(ed*(v_k.y<1.5&&!corner?1.:.55),smoothstep(1.-wv*2.2-.004,1.-wv*.7,abs(v_b.y))); float fl=side?line(abs(fract(v_l.y/3.3)-.5),.03,fwidth(v_l.y/3.3)*1.2)*(1.-smoothstep(.3,.9,fwidth(v_l.y/3.3))):0.,bad=clamp(max(inf,hot)*(1.-heal),0.,1.); vec3 b=mix(vec3(.05,.42,.80),vec3(.25,1.1,1.6),heal)*(ed*.85+fl*.13+.012+fr*.05); b=mix(b,vec3(2.4,.17,.10)*(ed*1.1+fl*.5+.10+.10*sin(u_time*5.+seed*9.)),bad); c=mix(c,b,X)+vec3(.12,.75,1.3)*xf(v_f.xz)*(.25+ed); }
  o=put(c,v_w,v_f.y);
}`;

/* ---- the attackers: every arm, leg, neck and finger is a tube round a spine that JavaScript moves */
const SPINE = `uniform sampler2D u_spine,u_tube;
vec4 sp(int i,int r){return texelFetch(u_spine,ivec2(clamp(i,0,${SEG}),r),0);}
/* the frame of the tube at a point: t along it, s and b across */
void around(int i,int r,vec3 ref,out vec3 t,out vec3 s,out vec3 b,out float sl){vec4 a=sp(i-1,r),c=sp(i+1,r);vec3 d=c.xyz-a.xyz;float l=max(length(d),1e-4);t=d/l;sl=(c.w-a.w)/l;s=cross(t,ref);s/=max(length(s),1e-4);b=cross(s,t);}
`;
const VS_TUBE = HEAD + BEND + SPINE + `layout(location=0) in vec2 a; out vec3 v_f,v_w,v_n,v_fn,v_t; out vec3 v_u; flat out vec4 v_c,v_p; flat out float v_id,v_up;
void main(){ int r=gl_InstanceID,i=int(a.x+.5); vec4 z=texelFetch(u_tube,ivec2(3,r),0); v_up=z.y; v_c=texelFetch(u_tube,ivec2(0,r),0); v_p=texelFetch(u_tube,ivec2(1,r),0); vec4 q=texelFetch(u_tube,ivec2(2,r),0); v_id=float(r); if(v_c.a<=0.||v_p.x>=1.||v_p.y>6.5){ gl_Position=vec4(2.,2.,2.,1.); v_f=v_w=v_n=v_fn=v_t=v_u=vec3(0); return; }
  vec4 c=sp(i,r); vec3 t,s,b; float sl; around(i,r,q.xyz,t,s,b,sl); v_t=t; vec3 n=normalize(cos(a.y)*s+sin(a.y)*b*z.x); v_f=c.xyz+(cos(a.y)*s*z.x+sin(a.y)*b)*c.w; v_fn=normalize(n-t*clamp(sl,-3.,3.)); if(i==0) v_fn=-t; if(i==${SEG}) v_fn=t; v_u=vec3(a.x/${SEG}.,a.y,a.x/${SEG}.*q.w); v_w=bend(v_f); v_n=frame(v_f)*v_fn; gl_Position=u_vp*vec4(v_w,1.); }`;
/* v_c: colour and strength. v_p: gone, kind, tame (caught by VYREX), heat */
const FS_TUBE = HEAD + NOISE + LIGHT + BEND + `
in vec3 v_f,v_w,v_n,v_fn,v_t,v_u; flat in vec4 v_c,v_p; flat in float v_id,v_up; out vec4 o;
void main(){
  vec3 N=normalize(v_n),E=normalize(u_eye-v_w),n=normalize(v_fn); float nd=max(dot(N,E),0.),f1=pow(1.-nd,1.6),fr=pow(1.-nd,3.2),gone=v_p.x,tame=v_p.z,heat=v_p.w; int k=int(v_p.y+.5); vec3 col=mix(v_c.rgb,vec3(.16,1.1,1.75),tame),em=vec3(0);
  float an=v_u.y,L=v_u.z,u=v_u.x,q=noise(vec2(L*.16+v_id*3.,sin(an)*1.6+cos(an)*1.1))*.6+noise(v_f.xy*.5+v_f.z*.31)*.4;
  if(gone>.001){ float z=q-gone*1.06; if(z<0.) discard; em+=vec3(.5,2.2,3.2)*smoothstep(.10,0.,z); }
  { float z=v_up-v_f.y-q*9.; if(z<0.) discard; em+=col*smoothstep(5.,0.,z)*2.2; } if(v_c.a<.999&&h21(gl_FragCoord.xy)>v_c.a) discard;
  mat3 F=frame(v_f); vec3 ef=transpose(F)*E,c=vec3(.030,.026,.034)*(.12+lamps(v_f,n,ef,1.1)*1.5+day(N)*1.4),Rf=reflect(-E,N); c+=mix(vec3(.02,.05,.11),vec3(.10,.03,.04),u_threat)*(.15+.85*smoothstep(-.2,.9,Rf.y))*(.12+fr*.9);
  float ra=.24,rb=1.25,pat=0.,run=.5+.5*sin(L*.16-u_time*3.2+v_id);
  if(k==0){ ra=.10; rb=.80; float bu=noise(vec2(an*6.,L*.55)+v_id*3.)*.6+noise(vec2(an*15.,L*1.4))*.4; vec3 M=normalize(N+(bu-.5)*1.1*normalize(cross(N,vec3(.3,.8,.5)))); c*=.35+1.1*bu; c+=vec3(1.,.55,.6)*pow(max(dot(reflect(-E,M),normalize(vec3(.3,.8,.5))),0.),26.)*.30; /* flesh: veins and glowing suckers */ float v=1.-smoothstep(.0,.075,abs(noise(vec2(L*.22,an*1.5+sin(L*.1)))-.5)); pat=v*(.20+.55*run); vec2 s=vec2(fract(L*.20)-.5,(abs(abs(an-PI)-.42)-.0)*1.9); float d=length(s*vec2(1.,1.)); pat+=(line(abs(d-.26),.045,.05)*1.5+line(d,.10,.08)*.8)*step(abs(an-PI),1.1)*(1.-u*.4); }
  else if(k==1){ /* armour: pointed plates of dark metal that lie over each other, each with a ridge. The light is inside; it runs through the body and comes out under the edges */
    float x0=u*14.,sa=fract(an*1.9099)-.5,tip=1.-2.*abs(sa),x8=x0+.62*tip*(2.-tip),s=fract(x8),bd=v_id+u,fs=fwidth(x8),pu=pow(.5+.5*cos(6.2832*(bd*.5-u_time*.42)),9.)+.5*pow(.5+.5*cos(6.2832*(bd-u_time*.60)),14.),sc=noise(vec2(an*22.,L*.5))*.5+noise(vec2(an*9.,L*2.3))*.5;
    vec3 T=normalize(v_t),S=cross(n,T),m=normalize(n+S*(sa>0.?.62:-.62)*smoothstep(0.,.10,abs(sa))+T*mix(-1.2,.55,smoothstep(.04,.30,s))+(sc-.5)*.5),M=F*m,R2=reflect(-E,M); float nk=max(dot(M,E),0.),fk=pow(1.-nk,4.),gap=smoothstep(.12+fs*.7,.0,s)*(1.-.75*smoothstep(.5,1.6,fs)),pl=1.-smoothstep(.20,.05,s);
    c=vec3(.030,.034,.036)*(.10+lamps(v_f,m,ef,1.6)*.30+day(M)*1.6)*(.5+sc)*pl+vec3(.42,.55,.52)*(pow(max(dot(R2,normalize(vec3(.3,.9,.3))),0.),7.)*.16+pow(max(dot(R2,normalize(vec3(-.6,.5,.6))),0.),20.)*.30)*(.35+sc)*pl+vec3(.05,.10,.12)*fk*pl;
    pat=gap*(.16+2.6*pu)*(.45+.55*tip)+line(abs(sa),.010,fwidth(an*1.9099))*.55*pu*pl; ra=0.; rb=.05; }
  else if(k==2||k==6){ if(k==6&&h21(floor(gl_FragCoord.xy))>smoothstep(.02,.42,u)*1.1) discard; /* a figure of light: fine lines round and along it */ float a1=line(abs(fract(an*2.5465)-.5),.022,fwidth(an*2.5465)*1.1),a2=line(abs(fract(L*.30)-.5),.035,fwidth(L*.30)*1.1); pat=(a1*.55+a2*.42)*(.35+.9*pow(run,3.)); }
  else if(k==3){ /* cloth: folds that disappear towards the ground */ float w=sin(an*9.+noise(vec2(an*2.,L*.05+u_time*.3))*5.),fd=smoothstep(.02,.30,u); if(h21(floor(gl_FragCoord.xy))>fd*1.6) discard; pat=pow(.5+.5*w,6.)*.42*fd; c*=.6+.4*w; }
  else if(k==4){ /* steel */ c+=vec3(.05,.055,.07)*(.3+f1)+vec3(.9,.95,1.1)*pow(max(dot(Rf,normalize(vec3(.2,.9,.4))),0.),22.)*.5; pat=line(abs(fract(L*.06-u_time*.25)-.5),.02,.03)*.9; }
  else if(k==5){ /* roots: a pulse that runs outwards */ float v=1.-smoothstep(.0,.10,abs(noise(vec2(L*.30,an*1.3))-.5)); pat=v*.35+pow(.5+.5*sin(L*.11-u_time*2.6),10.)*1.5; }
  em+=col*(pat*(.75+heat*.9)+f1*ra+fr*(rb+heat*.7)); c+=em; o=put(c*(1.-xr(v_f.xz)*.45)+em*xr(v_f.xz)*.35+rings(v_f.xz)*.25,v_w,v_f.y);
}`;
/* dust of light on every attacker. When it is stopped the dust flies off and into the tower */
const FLY = `
/* q: 0 on the body, 1 inside the tower */
vec3 fly(vec3 p,vec3 n,float q,vec4 s){ if(q<=0.) return p; float b=1.-pow(1.-min(q*2.4,1.),3.),k=smoothstep(.22,1.,q); vec3 a=p+n*b*(10.+34.*s.x)+vec3(s.y-.5,s.z*.9,s.x-.5)*b*26.; vec3 T=vec3((s.x-.5)*5.,152.+(s.y-.5)*9.,(s.z-.5)*5.); vec3 m=mix(a,T,k*k*(3.-2.*k)); float w=sin(k*PI),g=s.w*6.2832+k*9.; m.y+=w*(18.+42.*s.z); m.xz+=vec2(cos(g),sin(g))*w*9.; return m; }
`;
const VS_DUST = HEAD + BEND + SPINE + FLY + `layout(location=0) in vec4 a; uniform float u_px; out vec4 v_c;
void main(){ int r=int(a.x+.5),i=int(floor(a.y)); vec4 col=texelFetch(u_tube,ivec2(0,r),0),p=texelFetch(u_tube,ivec2(1,r),0),q=texelFetch(u_tube,ivec2(2,r),0),z=texelFetch(u_tube,ivec2(3,r),0); v_c=vec4(0); gl_PointSize=1.; if(col.a<=0.||p.x>=1.){ gl_Position=vec4(2.,2.,2.,1.); return; }
  vec4 s=vec4(a.w,hs(a.w*917.),hs(a.w*371.+3.),hs(a.w*533.+7.)); float y=a.y; if(p.y>6.5&&p.y<7.5) y=mod(a.y+u_time*(.5+2.2*s.y*s.y),${SEG}.-.01); i=int(floor(y)); vec3 t,e,b; float sl; around(i,r,q.xyz,t,e,b,sl); vec4 c=mix(sp(i,r),sp(i+1,r),fract(y)); vec3 n=cos(a.z)*e*z.x+sin(a.z)*b; float far=pow(s.x,7.); vec3 x=c.xyz+(n*(c.w*(1.03+.05*s.y)/z.z+far*7.)+vec3(sin(u_time*1.1+s.y*40.),sin(u_time*.9+s.z*40.)+.6,cos(u_time+s.w*40.))*far*3.5)*z.z;
  float g=clamp(p.x*1.55-s.z*.55,0.,1.); vec3 f=fly(x,n,g,s); vec4 w=vec4(bend(f),1.); gl_Position=u_vp*w; float tw=.55+.45*sin(u_time*(2.+5.*s.y)+s.w*50.); vec3 cc=mix(col.rgb,vec3(.30,1.15,1.75),max(p.z,smoothstep(0.,.3,g))); v_c=vec4(cc*(.34+.8*tw*s.z)*(1.+g*1.6),col.a*(1.-smoothstep(.90,1.,g))*smoothstep(0.,4.,z.y-x.y+4.)); float dot_=u_px*(.85+1.5*s.y*s.y+g*1.1)*z.z/gl_Position.w; gl_PointSize=clamp(dot_/(1.+dot_*.045),1.3,18.); v_c.a*=clr(gl_Position.w,20.); }`;
const FS_DOT = HEAD + `in vec4 v_c; out vec4 o; void main(){ vec2 p=gl_PointCoord*2.-1.; float d=dot(p,p); if(d>1.) discard; float a=(1.-d); o=vec4(v_c.rgb*a*a*v_c.a,1.); }`;

/* ---- a person. Not made of parts: the card walks along every ray until it meets one closed body with a jacket, a face and
   real hands (the joints come from titans.js). Threads of light flow over it. u_at: x, z, size, yaw; u_mv: how far it is there,
   gone, 1 = longer hair, how far the light has turned; u_hd: where the head looks */
const VS_MAN = HEAD + BEND + `layout(location=0) in vec4 a; uniform vec4 u_at; uniform float u_base; out vec3 v_p; void main(){ v_p=vec3(a.x*56.,a.y*107.-1.,a.z*35.+3.5); float c=cos(u_at.w),s=sin(u_at.w); vec3 q=vec3(v_p.x*c+v_p.z*s,v_p.y,v_p.z*c-v_p.x*s)*u_at.z,o=vec3(u_at.x,u_base,u_at.y); gl_Position=u_vp*vec4(bend(o)+frame(o)*q,1.); }`;
const FS_MAN = HEAD + LIGHT + BEND + `
in vec3 v_p; uniform vec4 u_at,u_mv,u_mc,u_j[${NJ}]; uniform vec2 u_hd,u_res; uniform float u_tan1,u_base; out vec4 o; float skin; bool far;
float n3(vec3 p){vec3 i=floor(p),f=fract(p);f=f*f*(3.-2.*f);float n=dot(i,vec3(1.,57.,113.));return mix(mix(mix(hs(n),hs(n+1.),f.x),mix(hs(n+57.),hs(n+58.),f.x),f.y),mix(mix(hs(n+113.),hs(n+114.),f.x),mix(hs(n+170.),hs(n+171.),f.x),f.y),f.z);}
float cap(vec3 p,vec4 a,vec4 b){vec3 q=p-a.xyz,d=b.xyz-a.xyz;float h=clamp(dot(q,d)/dot(d,d),0.,1.);return length(q-d*h)-mix(a.w,b.w,h);}
float sm(float a,float b,float k){float h=max(k-abs(a-b),0.)/k;return min(a,b)-h*h*k*.25;}
float egg(vec3 p,vec3 r){float k=length(p/r);return k*(k-1.)/max(length(p/(r*r)),1e-4);}
float head(vec3 p){ p-=u_j[9].xyz; float c=cos(u_hd.x),s=sin(u_hd.x); p.xz=mat2(c,s,-s,c)*p.xz; c=cos(u_hd.y); s=sin(u_hd.y); p.yz=mat2(c,s,-s,c)*p.yz; vec3 q=vec3(abs(p.x),p.yz);
  float d=sm(egg(p-vec3(0.,7.4,-.2),vec3(3.75,4.6,4.5)),cap(p,vec4(0.,4.3,1.2,3.0),vec4(0.,1.9,2.9,1.35)),1.7); d=sm(d,cap(p,vec4(0.,6.9,4.0,.35),vec4(0.,4.95,5.0,.62)),.7); d=sm(d,cap(q,vec4(.7,7.6,3.75,.55),vec4(2.4,7.3,3.0,.5)),.8); d+=.35*exp(-dot((q-vec3(1.55,6.5,4.3))*vec3(.9,1.3,.9),(q-vec3(1.55,6.5,4.3))*vec3(.9,1.3,.9))*1.6); d=sm(d,egg(q-vec3(3.75,5.9,-.3),vec3(.55,1.25,.85)),.3);
  float h=egg(p-vec3(0.,8.35,-1.0),vec3(4.35,4.55,4.95)); if(u_mv.z>.5) h=sm(h,cap(p*vec3(.86,1.,1.),vec4(0.,7.2,-1.9,4.0),vec4(0.,-1.4,-2.9,2.7)),2.); skin=h<d?0.:1.; return min(d,h); }
float hand(vec3 p,int i){ vec4 w=vec4(u_j[i].xyz,1.05),a=u_j[i+1],b=u_j[i+2]; float d=sm(cap(p,w,a),cap(p,w,b),1.3); d=sm(d,cap(p,vec4(mix(a.xyz,b.xyz,.5),.95),w),.9); for(int k=0;k<4;k++){ vec4 t=u_j[i+3+k]; float f=float(k)/3.; vec3 m=mix(a.xyz,b.xyz,f),e=u_j[i+9+k].xyz; d=sm(d,min(cap(p,vec4(m,.82),vec4(e,.72)),cap(p,vec4(e,.72),t)),.35); } d=sm(d,cap(p,u_j[i+8],u_j[i+7]),.9); return d; }
/* the body: x how far away */
float map(vec3 p){
  far=false; vec3 q=vec3(p.xy,p.z*1.42); float d=sm(cap(q,u_j[2],u_j[3]),cap(q,u_j[4],u_j[5]),4.); d=sm(d,cap(q,u_j[0],u_j[1]),3.); d=sm(d,cap(p,u_j[6],u_j[7]),3.4)*.86;
  float a=sm(cap(p,u_j[20],u_j[21]),cap(p,u_j[21],u_j[22]),.6),b=sm(cap(p,u_j[36],u_j[37]),cap(p,u_j[37],u_j[38]),.6); d=sm(d,min(a,b),1.5); d=max(d,40.2-p.y); skin=0.;
  float l=min(sm(cap(p,u_j[10],u_j[11]),cap(p,u_j[11],u_j[12]),.8),sm(cap(p,u_j[15],u_j[16]),cap(p,u_j[16],u_j[17]),.8)); d=min(d,l); d=min(d,min(cap(p,u_j[13],u_j[14]),cap(p,u_j[18],u_j[19])));
  float c=cap(p,u_j[8],vec4(u_j[8].xyz+vec3(0.,2.6,.2),u_j[8].w*.94)); d=min(d,max(c,p.y-u_j[8].y-2.6)); float k=cap(p,vec4(u_j[8].xyz,2.6),vec4(u_j[9].xyz+vec3(0.,3.,0.),2.45)); if(k<d){ d=k; skin=1.; }
  float g=length(p-u_j[9].xyz-vec3(0.,5.6,0.))-9.4; if(g>1.2){ if(g<d){ d=g; far=true; } } else { float s0=skin,h=head(p); if(h>d) skin=s0; else far=false; d=min(d,h); }
  for(int i=0;i<2;i++){ int n=i==0?23:39; float g2=length(p-u_j[n].xyz)-12.; if(g2>1.2){ if(g2<d){ d=g2; far=true; } } else { float h=hand(p,n); if(h<d){ d=h; skin=1.; far=false; } } } return d; }
void main(){
  float c=cos(u_at.w),s=sin(u_at.w); vec3 O=vec3(u_at.x,u_base,u_at.y),B=bend(O); mat3 F=frame(O); vec3 e=transpose(F)*(u_eye-B)/u_at.z,ro=vec3(e.x*c-e.z*s,e.y,e.z*c+e.x*s),rd=normalize(v_p-ro),lo=vec3(-28.,-1.,-14.),hi=vec3(28.,106.,21.); vec3 t0=(lo-ro)/rd,t1=(hi-ro)/rd,a=min(t0,t1),b=max(t0,t1); float tn=max(max(a.x,a.y),max(a.z,0.)),tf=min(b.x,min(b.y,b.z)),t=tn,m=1e3,tm=tn,px=2.*u_tan1/u_res.y,d=0.; bool hit=false;
  for(int i=0;i<60;i++){ d=map(ro+rd*t); if(d<m&&!far){ m=d; tm=t; } if(d<px*t*.35){ hit=true; break; } t+=d*.92; if(t>tf) break; }
  float cover=hit?1.:1.-smoothstep(px*t*.35,px*tm*1.35,m); if(cover<=.004&&m>3.5) discard; vec3 p=ro+rd*tm,n=vec3(0.); map(p); float sk=skin; vec2 h=vec2(.05+px*tm*.4,-1.)*vec2(1.,.05+px*tm*.4); { float z=.06+px*tm*.5; vec2 k=vec2(1.,-1.); n=normalize(k.xyy*map(p+k.xyy*z)+k.yyx*map(p+k.yyx*z)+k.yxy*map(p+k.yxy*z)+k.xxx*map(p+k.xxx*z)); }
  float ao=clamp(map(p+n*2.6)/2.6,0.,1.)*.6+.4*clamp(map(p+n*.9)/.9,0.,1.),nd=max(dot(n,-rd),0.),f1=pow(1.-nd,1.7),fr=pow(1.-nd,3.6); vec3 col=u_mc.rgb;
  vec3 q=vec3(p.x*.21,p.y*.017-u_time*.030,p.z*.21)+u_at.w*3.+u_mv.z*7.; float g=n3(q)+.34*n3(q*vec3(2.6,2.1,2.6)+4.),fq=g*(sk>.5?9.:21.),fw=fwidth(fq),l1=(1.-smoothstep(.05,.05+fw*1.1,abs(fract(fq)-.5)))*(1.-smoothstep(.45,1.3,fw)); float pu=n3(vec3(p.x*.13,p.y*.075-u_time*.75,p.z*.13)+9.),pv=n3(vec3(p.x*.3,p.y*.16-u_time*1.5,p.z*.3)+3.); pu=pu*pu*pu*3.2; pv=pow(pv,5.)*2.2;
  float hem=line_(abs(p.y-41.2),.16,px*tm)*step(40.2,p.y),cuff=0.;
  vec3 mp=vec3(u_at.x+(p.x*c+p.z*s)*u_at.z,u_base+p.y*u_at.z,u_at.y+(p.z*c-p.x*s)*u_at.z),nm=vec3(n.x*c+n.z*s,n.y,n.z*c-n.x*s),em=vec3(-rd.x*c-rd.z*s,-rd.y,-rd.z*c+rd.x*s);
  vec3 k=mix(vec3(.016,.020,.032),vec3(.040,.044,.060),sk)*(.25+lamps(mp,nm,em,.7)*1.1)*ao; k+=col*(l1*(.10+1.05*pu)*mix(1.,.45,sk)+pv*.22+f1*mix(.09,.16,sk)+fr*.80+hem*.5+mix(.012,.055,sk))*mix(.35,1.,ao);
  /* it builds up from the feet, and goes away as dust */
  float z=n3(p*.33)*.7+n3(p*.9)*.3,up=u_mv.x-p.y-z*9.; if(up<0.) cover=0.; else k+=col*smoothstep(5.,0.,up)*1.6; if(u_mv.y>.001){ float y=z-u_mv.y*1.12; if(y<0.) cover=0.; else k+=vec3(.5,2.2,3.2)*smoothstep(.10,0.,y); }
  float au=exp(-max(m,0.)*1.5)*.13*(1.-u_mv.y)*step(0.,up); vec3 w=B+F*(vec3(p.x*c+p.z*s,p.y,p.z*c-p.x*s)*u_at.z); vec4 cl=u_vp*vec4(w,1.); gl_FragDepth=clamp(cl.z/cl.w*.5+.5,0.,1.); if(cover<=.004&&au<.01) discard; o=vec4((k*cover+col*au*(1.-cover))*u_mc.a,cover*u_mc.a); }`;
/* ---- a big curved screen with a picture of the real console. u_pa: middle of the lower edge, turn; u_pb: width, height, how round, how much is open */
const VS_PANE = HEAD + BEND + `layout(location=0) in vec4 a; uniform vec4 u_pa,u_pb; out vec2 v_u; out vec3 v_w; out float v_n; void main(){ float an=a.x*u_pb.x/u_pb.z,c=cos(u_pa.w),s=sin(u_pa.w); vec3 p=vec3(sin(an)*u_pb.z,a.y*u_pb.y,(1.-cos(an))*u_pb.z),o=u_pa.xyz; v_u=vec2(a.x+.5,1.-a.y); v_w=bend(o)+frame(o)*vec3(p.x*c+p.z*s,p.y,p.z*c-p.x*s); v_n=0.; gl_Position=u_vp*vec4(v_w,1.); }`;
const FS_PANE = HEAD + `in vec2 v_u; in vec3 v_w; in float v_n; uniform sampler2D u_pic; uniform vec4 u_pb; uniform float u_bright; out vec4 o; void main(){ vec2 q=abs(v_u-.5)*2.,w=fwidth(q); float k=u_pb.w,open=k*1.04-q.x; if(open<0.) discard; vec3 t=texture(u_pic,gl_FrontFacing?v_u:vec2(1.-v_u.x,v_u.y)).rgb; t=pow(t,vec3(2.2)); vec3 c=t*3.1+vec3(.004,.007,.014); float b=max(smoothstep(1.-w.x*2.2-.004,1.-w.x*.6,q.x),smoothstep(1.-w.y*2.2-.006,1.-w.y*.6,q.y)); c+=vec3(.20,1.0,1.7)*(b*.85+smoothstep(.05,0.,open)*step(k,.995)*2.2); c*=.97+.03*sin(v_u.y*900.); if(!gl_FrontFacing) c*=.25; o=put(c*u_bright,v_w,400.); }`;
/* ---- clouds of points. kind 0 a figure (skull), 1 a whirl, 2 rising embers, 3 a halo, 4 dust in space */
const VS_CLOUD = HEAD + BEND + FLY + `layout(location=0) in vec4 a; layout(location=1) in vec4 s; uniform int u_kind; uniform vec4 u_c,u_par,u_col; uniform vec3 u_g; uniform float u_px; out vec4 v_c;
void main(){ float t=u_time,k=u_col.a,q=0.,sz=1.; vec3 p,n=vec3(0,1,0),c=u_col.rgb; float al=1.; mat3 F=frame(u_c.xyz); vec3 O=bend(u_c.xyz),w; float g=clamp(u_g.x*1.55-s.z*.55,0.,1.);
  if(u_kind==0){ p=a.xyz; if(a.w>1.5&&a.w!=3.){ float j=u_par.x*clamp((a.w-1.5)/1.4,0.,1.); p.y-=j*u_c.w*.22; p.z-=j*u_c.w*.06; } float gl=step(.80,hs(floor(p.y*.35)+floor(t*11.)*3.1))*u_par.y; p.x+=(hs(floor(p.y*.35)*7.+floor(t*11.))-.5)*u_c.w*.55*gl; float y=u_par.z; p.xz=mat2(cos(y),-sin(y),sin(y),cos(y))*p.xz; p+=vec3(sin(t*1.3+s.x*30.),cos(t*1.1+s.y*30.),sin(t+s.z*30.))*.35+normalize(p+.01)*pow(s.x,9.)*14.; /* goes out like an old screen */ float off=u_par.w; p.y*=1.-.985*smoothstep(0.,.62,off); p.x*=1.+1.1*smoothstep(.15,.62,off)-2.08*smoothstep(.66,1.,off); p.z*=1.-.9*smoothstep(0.,.6,off); p=mix(vec3((s.xyz-.5)*vec3(60.,20.,60.)-vec3(0.,u_c.w*1.4,0.)),p,k*k*(3.-2.*k)); if(a.w==3.){ c=vec3(3.,1.1,.25); sz=1.8; } al=(.20+.80*smoothstep(-.1,.75,normalize(p).z))*(.16+.20*s.y)*(.7+.3*sin(t*3.+s.w*40.)); if(a.w==3.) al=.4; else if(a.w>3.5||(a.w>1.1&&a.w<1.4)){ al=.42; c=mix(c,vec3(2.6,1.2,.7),.55); } vec3 f=u_c.xyz+p; if(g>0.){ f=fly(f,normalize(p),g,s); c=mix(c,vec3(.3,1.15,1.75),smoothstep(0.,.3,g)); al*=1.-smoothstep(.9,1.,g); w=bend(f); } else w=O+F*(p*vec3(1.,u_flip,1.)); }
  else if(u_kind==1){ float H=u_par.z; if(s.w>.66){ float r=u_par.y*(.36+1.25*s.y*s.y),an=s.x*6.2832+t*26./r+u_g.y; p=vec3(cos(an)*r,(s.z-.5)*2.2,sin(an)*r); p.yz=vec2(p.y*.83-p.z*.56,p.y*.56+p.z*.83); p.xy=vec2(p.x*.976+p.y*.218,p.y*.976-p.x*.218); p.y+=H; c=mix(vec3(2.4,1.2,.5),c,smoothstep(.1,.8,s.y)); al=.42*k; } else { float y=fract(s.x+u_par.w*(.10+.09*s.y)),r=mix(u_par.x,u_par.y*.42,smoothstep(.25,1.,y))*(.30+.85*s.z)*(1.-.45*sin(y*PI)),an=s.y*6.2832+y*(8.+5.*s.z)+t*1.5; p=vec3(cos(an)*r,y*H,sin(an)*r); c=mix(vec3(.55,1.1,1.6),c,smoothstep(.0,.55,y)); al=.26*smoothstep(0.,.08,y)*(1.-smoothstep(.93,1.,y))*step(y,k*1.05); sz=1.15; } vec3 f=u_c.xyz+p; if(g>0.){ f=fly(f,normalize(vec3(p.x,.1,p.z)),g,s); c=mix(c,vec3(.3,1.15,1.75),smoothstep(0.,.3,g)); al*=1.-smoothstep(.9,1.,g); } w=bend(f); }
  else if(u_kind==2){ float y=fract(s.x+t*(.06+.08*s.y)),r=sqrt(s.z)*u_par.x*(1.-.35*y),an=s.w*6.2832+y*u_par.w+t*.25; p=vec3(cos(an)*r,y*u_par.z,sin(an)*r*u_par.y); al=.46*smoothstep(0.,.06,y)*(1.-y)*k*(1.-u_g.x); c*=.5+s.y; w=bend(u_c.xyz+p); }
  else if(u_kind==3){ float an=s.x*6.2832+t*(.35+.25*s.y),r=u_par.x*(1.+.07*(s.z-.5)),b=floor(s.w*3.); vec3 e=vec3(cos(an)*r,(s.y-.5)*1.1,sin(an)*r); float ti=(b-1.)*.42+sin(t*.23+b)*.14; e.yz=mat2(cos(ti),-sin(ti),sin(ti),cos(ti))*e.yz; p=e; al=k*(.35+.65*pow(.5+.5*sin(an*2.-t*2.+b*2.),3.)); w=O+F*(p*vec3(1.,u_flip,1.)); }
  else if(u_kind==4){ float an=s.x*6.2832+t*.006,el=s.y*1.9,rr=R+40.+pow(s.z,1.7)*520.; w=vec3(cos(an)*sin(el)*rr,cos(el)*rr-R,sin(an)*sin(el)*rr); al=k*(.3+.7*s.w); sz=.9+s.w; }
  gl_Position=u_vp*vec4(w,1.); v_c=vec4(c*(1.+g*1.4),al); float dot_=u_px*sz*u_g.z*(.7+1.3*s.y)/gl_Position.w; gl_PointSize=clamp(dot_/(1.+dot_*.055),1.2,15.); }`;
/* cars wait at the edge of a place that an attacker has taken: s way along the street, a street, w: x how much it brakes, y still to be seen */
const QUEUE = `
float queue(float s,vec4 a,out vec2 w){ w=vec2(0.,1.); for(int i=1;i<${NZ};i++){ float t=u_za[i].w; if(t<.01) continue; vec2 c=u_zn[i].xy-a.xy; float m=dot(c,a.zw),r=u_zn[i].w+3.,q2=r*r-dot(c,c)+m*m; if(q2<=0.) continue; float h=sqrt(q2),b=m-h,q=clamp(b,0.,46.); if(s<b-q||s>m+h) continue; float k=(s-b+q)/(q+2.*h); w.x=max(w.x,t*smoothstep(.02,.35,k)); w.y*=1.-t*max(smoothstep(.93,1.,k),step(q,8.)); s=mix(s,b-q+k*q,t); } return s; }
`;
/* cars: points that run along the streets */
const VS_CARS = HEAD + BEND + QUEUE + `layout(location=0) in vec4 a; layout(location=1) in vec4 b; uniform float u_px,u_net; out vec4 v_c; void main(){ vec2 w; float s0=fract(b.z+u_time*b.y/b.x)*b.x,s=queue(s0,a,w); vec3 p=vec3(a.x+a.z*s,1.1,a.y+a.w*s); gl_Position=u_vp*vec4(bend(p),1.); v_c=vec4(b.w<.5?vec3(.75,.92,1.):b.w<1.5?vec3(1.,.50,.16):vec3(.12,.75,1.),(.75+.25*sin(u_time*3.+b.z*60.))*smoothstep(0.,.04,s/b.x)*smoothstep(1.,.96,s/b.x)*w.y); v_c.rgb=mix(v_c.rgb,vec3(1.8,.12,.06),w.x); gl_PointSize=clamp(u_px*1.25/gl_Position.w,1.2,8.); v_c.a*=smoothstep(26.,60.,gl_Position.w)*clr(gl_Position.w,2.); }`;
const VS_SPARK = HEAD + BEND + `layout(location=0) in vec4 a; layout(location=1) in vec4 b; layout(location=2) in vec4 c; uniform float u_px; out vec4 v_c; void main(){ float t=u_time-a.w,u=t/b.w; if(t<0.||u>=1.||b.w<=0.){ gl_Position=vec4(2.,2.,2.,1.); gl_PointSize=1.; v_c=vec4(0); return; } float d=(1.-exp(-t*1.7))/1.7; vec3 p=a.xyz+b.xyz*d+vec3(0.,-13.*t*t,0.); p.y=max(p.y,.6); gl_Position=u_vp*vec4(bend(p),1.); v_c=vec4(c.rgb,(1.-u)*(1.-u)); gl_PointSize=clamp(u_px*c.a*(1.-.5*u)/gl_Position.w,1.2,20.); }`;
const VS_GLOW = HEAD + BEND + `layout(location=0) in vec4 a; layout(location=1) in vec4 b; uniform float u_px; out vec4 v_c; void main(){ gl_Position=u_vp*vec4(bend(a.xyz),1.); gl_Position.z-=.0006*gl_Position.w; v_c=b; gl_PointSize=clamp(u_px*a.w/gl_Position.w,1.5,700.); vec2 e=abs(gl_Position.xy/gl_Position.w); v_c.a*=(1.-smoothstep(.90,1.,max(e.x,e.y))*step(40.,gl_PointSize))*smoothstep(a.w*.15,a.w*.9,gl_Position.w); }`;
const FS_GLOW = HEAD + `in vec4 v_c; out vec4 o; void main(){ vec2 p=gl_PointCoord*2.-1.; float d=dot(p,p); if(d>1.) discard; float a=1.-d; o=vec4(v_c.rgb*v_c.a*(a*a*a*.55+exp(-d*26.)*1.5),1.); }`;
/* ribbons that always turn to the camera: beams, threads, lightning */
const VS_RIB = HEAD + BEND + `layout(location=0) in vec4 a; layout(location=1) in vec4 b; layout(location=2) in vec4 c; layout(location=3) in vec2 d; uniform vec2 u_res; out vec4 v_c; out vec3 v_u;
void main(){ vec4 p=u_vp*vec4(bend(a.xyz),1.),q=u_vp*vec4(bend(b.xyz),1.); vec2 e=(q.xy/max(q.w,.1)-p.xy/max(p.w,.1))*u_res; float l=length(e); e=l>1e-4?e/l:vec2(0,1); vec2 n=vec2(-e.y,e.x); float w=max(b.w*u_res.y*d.y/p.w,.9); p.xy+=n*a.w*w/u_res*2.*p.w; gl_Position=p; v_c=c; v_c.a*=clr(p.w,30.); v_u=vec3(a.w,d.x,b.w); }`;
const FS_RIB = HEAD + `in vec4 v_c; in vec3 v_u; out vec4 o; void main(){ float d=abs(v_u.x),a=exp(-d*d*5.)*.45+exp(-d*d*60.)*1.4; float f=v_u.y; if(f>.0001) a*=.35+1.9*pow(.5+.5*sin(f*6.2832-u_time*9.),7.); o=vec4(v_c.rgb*v_c.a*a*(1.-smoothstep(.85,1.,d)),1.); }`;

/* ---- single things. solid: 1 light, 2 dark glass, 3 black hole, 4 eye, 5 gold, 6 the tower, 7 paper, 8 the lock */
const VS_OBJ = HEAD + BEND + `layout(location=0) in vec4 a; layout(location=1) in vec3 an; layout(location=2) in vec4 i0; layout(location=3) in vec4 i1; layout(location=4) in vec4 i2; layout(location=5) in vec4 i3; layout(location=6) in vec4 i4;
out vec3 v_f,v_w,v_n,v_l,v_ln; out float v_part; flat out vec4 v_c,v_x; flat out vec3 v_s; void main(){ vec3 p=a.xyz*i2.xyz; v_l=a.xyz; v_ln=an; v_part=a.w; v_s=i2.xyz; v_c=i3; v_x=vec4(i2.w,i4.xyz); vec3 q=qr(i1,p),n=qr(i1,an/max(abs(i2.xyz),vec3(1e-3))*sign(i2.xyz+1e-9)); mat3 F=frame(i0.xyz); v_f=i0.xyz+q; v_w=bend(i0.xyz)+F*(q*vec3(1.,u_flip,1.)); v_n=F*normalize(n); gl_Position=u_vp*vec4(v_w,1.); }`;
const FS_OBJ = HEAD + NOISE + LIGHT + BEND + `
in vec3 v_f,v_w,v_n,v_l,v_ln; in float v_part; flat in vec4 v_c,v_x; flat in vec3 v_s; out vec4 o; /* v_x: kind, glow, gone, seed */
void main(){
  vec3 N=normalize(v_n),E=normalize(u_eye-v_w),col=v_c.rgb,em=vec3(0); int k=int(v_x.x+.5); float nd=max(dot(N,E),0.),fr=pow(1.-nd,3.),g=v_x.y,gone=v_x.z; if(k==1){ o=put(col*(1.+g)*(1.-gone),v_w,v_f.y); return; }
  if(gone>.001){ float z=noise(v_f.xy*.45+v_f.z*.3+v_x.w*9.)-gone*1.05; if(z<0.) discard; em+=vec3(.5,2.2,3.2)*smoothstep(.12,0.,z); }
  mat3 F=frame(v_f); vec3 ef=transpose(F)*E,nf=transpose(F)*N,lm=lamps(v_f,nf,ef,1.),Rf=reflect(-E,N),c;
  if(k==3){ o=put(vec3(2.6,1.3,.55)*pow(1.-nd,7.)*2.4+em,v_w,v_f.y); return; }
  if(k==4){ /* an eye that looks at the visitors */ vec3 q=normalize(v_l); float a=acos(clamp(q.z,-1.,1.)),an=atan(q.y,q.x),slit=length(vec2(q.x*(2.6+1.2*g),q.y*.85)); float ir=smoothstep(.62,.58,a); vec3 w=vec3(.10,.012,.018)*(.35+.6*nd)+vec3(1.4,.06,.04)*(1.-smoothstep(0.,.05,abs(noise(vec2(an*3.,a*5.)+3.)-.5)))*.30*smoothstep(.5,1.2,a); vec3 i=mix(vec3(3.2,.35,.05),vec3(2.8,1.5,.25),smoothstep(.58,.15,a))*(.45+.75*noise(vec2(an*9.,a*6.-u_time*.3))); c=mix(w,i,ir)*smoothstep(.17,.23,slit+step(.55,a)); c+=vec3(1.6)*pow(max(dot(Rf,normalize(vec3(-.3,.8,.6))),0.),60.)+col*fr*1.2; c+=vec3(2.,.3,.05)*exp(-pow((a-.60)*18.,2.))*.7; }
  else if(k==5){ float rr=length(v_l.xz),e=(smoothstep(.86,.90,rr)+line(abs(rr-.66),.018,fwidth(rr))+step(abs(v_l.x),.07)*step(abs(v_l.z),.46)+step(abs(abs(v_l.z)-.22),.06)*step(abs(v_l.x),.26))*step(.5,abs(v_ln.y)+step(.9,rr)); e=min(e,1.); c=vec3(.30,.13,.02)*(.05+lm*.45+day(N))+vec3(1.,.62,.2)*(.05+.9*pow(max(dot(Rf,normalize(vec3(.3,.8,.5))),0.),10.)); em+=vec3(1.5,.62,.12)*(e*.9+fr*.7)*(1.+g); }
  else if(k==6){ float y=v_l.y,an=atan(v_l.z,v_l.x),s=abs(fract(an*2.5465)-.5),l=line(s,.03,fwidth(an*2.5465)*1.2),run=pow(fract(y*2.2-u_time*.35),8.),q=abs(fract(y*26.)-.5),h=line(q,.06,fwidth(y*26.)*1.2); c=vec3(.05,.065,.085)*(.25+lm*1.2+day(N)*2.2)+vec3(.06,.16,.28)*fr; em+=vec3(.35,1.05,1.6)*(l*(.40+3.6*run*(1.+u_pulse*1.8)+u_pulse*1.4)+h*.22+fr*(.55+u_pulse*.9))+vec3(.5,1.2,1.7)*step(.5,v_part)*(1.1+u_pulse*2.); }
  else if(k==7){ vec2 q=v_l.xy; float b=max(abs(q.x)*2.,abs(q.y)*2.),l=line(abs(b-.93),.03,fwidth(b)*1.2); if(v_part>.5){ float y=q.y*2.,x=abs(q.x)*2.; l=max(l,line(abs(y-(-.05+x*.93)),.035,fwidth(y)*1.4)*step(-.1,y)); } else l=max(l,line(abs(fract(q.y*7.)-.5),.10,fwidth(q.y*7.))*step(b,.72)*.6); c=vec3(.06,.05,.055)*(.35+lm*.8+day(N)*2.)+col*.045; em+=col*(l*1.35+fr*.35)*(1.+g); }
  else if(k==8){ float hole=v_part>1.5?1.:0.,sh=v_part>.5&&v_part<1.5?1.:0.; c=vec3(.035,.05,.07)*(.3+lm*1.7+day(N)*2.)+vec3(.05,.12,.20)*(.3+fr); vec3 q=abs(vec3(v_l.x*2.,(v_l.y+.02)*2.38,v_l.z*5.88)); float mx=max(q.x,max(q.y,q.z)),e=q.x+q.y+q.z-mx-min(q.x,min(q.y,q.z)),ln=smoothstep(.90-fwidth(e),.94,e)*(1.-sh)*(1.-hole); em+=col*(ln*1.25+fr*.45+hole*2.6+sh*(pow(1.-nd,1.6)*.9+.05)+.018)*(1.+g); em+=col*line(abs(fract(v_l.y*7.)-.5),.025,fwidth(v_l.y*7.)*1.2)*.22*(1.-hole)*(1.-sh); }
  else if(k==9){ /* a crate of dark glass with light on its edges */ vec3 q=abs(v_l-vec3(0.,.5,0.))*2.; float mx=max(q.x,max(q.y,q.z)),e=q.x+q.y+q.z-mx-min(q.x,min(q.y,q.z)),w=fwidth(e); c=vec3(.03,.028,.036)*(.3+lm*1.3+day(N)*1.5); em+=col*(smoothstep(.93-w,.955,e)*1.3+fr*.3+.03)*(1.+g); }
  else if(k==11){ /* the core of the reactor: a small angry star */ vec3 q=normalize(v_l); vec2 m=vec2(atan(q.z,q.x)*2.2,q.y*3.4); float n1=fbm(m*1.7+vec2(u_time*.22,-u_time*.1)),n2=fbm(m*4.2+n1*3.-u_time*.35),cell=abs(n2-.5)*2.,sp=smoothstep(.30,.18,n1); c=vec3(0); em+=mix(vec3(.10,.010,.001),vec3(1.05,.26,.015),smoothstep(.32,.72,n1*.55+n2*.55))*(1.-sp*.9)+vec3(2.4,1.25,.35)*pow(1.-cell,9.)*(.5+g); em*=.55+.45*nd; em+=vec3(2.2,.7,.10)*pow(1.-nd,2.6)*(.9+g); }
  else if(k==12){ /* a dark ring with light that runs round it */ float an=atan(v_l.z,v_l.x)/6.2832,run=pow(fract(an*3.-u_time*.45+v_x.w*.3),6.),seg=line(abs(fract(an*36.)-.5),.05,fwidth(an*36.)*1.2); c=vec3(.05,.045,.04)*(.25+lm*1.4+day(N)*2.)+col*.03+vec3(.5,.35,.2)*pow(max(dot(Rf,normalize(vec3(.3,.8,.5))),0.),14.)*.5; em+=col*(fr*.7+pow(1.-nd,1.5)*.08+seg*.16+run*(.10+.45*nd))*(1.+g); }
  else if(k==10){ /* a wagon of the train: a row of lit windows */ vec2 g=vec2(fract(v_l.x*7.),v_l.y); float side=step(abs(v_ln.y),.5),wd=step(.14,g.x)*step(g.x,.86)*step(.42,g.y)*step(g.y,.80)*side*step(.5,abs(v_ln.z)); c=vec3(.05,.06,.08)*(.4+lm*1.6+day(N)*2.); em+=vec3(1.0,.86,.62)*wd*.95+col*line(abs(g.y-.18),.035,.03)*side*1.4+vec3(1.4,1.6,1.8)*step(.5,abs(v_ln.x))*step(.25,g.y)*step(g.y,.45); }
  else if(k==14){ /* a sheet of dark glass */ vec2 q=abs(v_l.xy)*2.; float b=max(q.x,q.y); c=vec3(.020,.028,.042)*(.6+fr); em+=col*(line(abs(b-.97),.018,fwidth(b)*1.2)*1.1+fr*.2+.012); }
  else if(k==13){ /* a piece of the street */ c=vec3(.045,.050,.062)*(.6+.8*noise(v_f.xz*1.7+v_f.y))*(.30+lm*2.2+day(N)*1.6); em+=col*fr*.25; }
  else { c=vec3(.03,.028,.036)*(.3+lm*1.7+day(N)*1.5)+vec3(.02,.05,.10)*(.2+fr); em+=col*(pow(1.-nd,1.6)*.35+fr*1.2+.10)*(1.+g); }
  o=put(c+em,v_w,v_f.y); }`;
/* clear things: 1 shield of hexagons, 2 a band of letters, 3 a cone of light, 4 a wall of light, 5 a sight that turns, 6 the disc round the black hole, 7 a ring that closes */
const FS_GLASS = HEAD + NOISE + BEND + `
in vec3 v_f,v_w,v_n,v_l,v_ln; in float v_part; flat in vec4 v_c,v_x; flat in vec3 v_s; uniform sampler2D u_text; uniform float u_wide[${WORDS}]; out vec4 o; /* v_x: kind, x, y, seed */
/* regular hexagons: place in the cell and number of the cell */
vec4 hexa(vec2 p){const vec2 s=vec2(1.,1.7320508);vec4 c=floor(vec4(p,p-vec2(.5,1.))/s.xyxy)+.5,h=vec4(p-c.xy*s,p-(c.zw+.5)*s);return dot(h.xy,h.xy)<dot(h.zw,h.zw)?vec4(h.xy,c.xy):vec4(h.zw,c.zw+.5);}
void main(){ int k=int(v_x.x+.5); vec3 N=normalize(v_n),E=normalize(u_eye-v_w),c=v_c.rgb; float A=v_c.a,nd=abs(dot(N,E)),fr=pow(1.-nd,2.2),a=0.;
  if(k==1){ vec3 q=normalize(v_l); vec4 h=hexa(q.xz/(1.+max(q.y,0.))*v_x.z*.5+v_x.w); vec2 b=abs(h.xy); float d=max(dot(b,vec2(.5,.8660254)),b.x),w=fwidth(d),e=smoothstep(.455-w,.47,d),cell=h21(h.zw+v_x.w*7.),f=v_x.y*1.3-q.y*.95; float grow=smoothstep(0.,.22,f-cell*.10+.02); a=(e*(.30+.65*pow(.5+.5*sin(u_time*1.6+cell*20.),5.))+.014+.10*step(.93,cell)*(.5+.5*sin(u_time*2.3+cell*90.))+fr*.42+.6*exp(-pow(f*9.,2.)))*grow; }
  else if(k==2){ float row=v_x.y,u=v_part*v_x.z-u_time*.035*v_x.w; float x=texture(u_text,vec2(fract(u)*u_wide[int(row)],(row+1.-clamp(v_l.y,.03,.97))/${WORDS}.)).r; float ln=line(min(v_l.y,1.-v_l.y),.02,.03); float front=dot(N,E)>0.?1.:.22; a=(x*1.5+ln*.7+.03)*front*(.85+.15*step(.1,fract(v_l.y*22.+u_time*2.))); }
  else if(k==3){ a=pow(nd,1.6)*.34*pow(max(1.-v_l.y,0.),1.3)*smoothstep(0.,.22,v_l.y)*(.8+.2*sin(v_l.y*60.-u_time*8.)); }
  else if(k==4){ float y=clamp(v_l.y,0.,1.),h=1.-y; vec2 gd=vec2(v_l.x*52.,y*26.-u_time*(2.+5.*h21(vec2(floor(v_l.x*52.),3.)))),gf=abs(fract(gd)-.5); float bit=step(.62,h21(floor(gd)))*step(max(gf.x,gf.y),.36); a=(.022+.13*h*h+bit*(.10+.62*h*h)+exp(-y*30.)*1.8+exp(-h*46.)*1.3)*pow(smoothstep(.5,.12,abs(v_l.x)),1.4)*smoothstep(26.,95.,length(v_w-u_eye)); /* not into the face of the visitor */ }
  else if(k==5||k==7){ float an=v_part*6.2832; a=k==7?1.3:step(.35,fract(an*1.9099+v_x.w))*(.9+.6*step(.88,fract(an*1.9099+v_x.w))); }
  else if(k==6){ float r=length(v_l.xz),an=atan(v_l.z,v_l.x); float n=noise(vec2(an*2.5+7./(r+.15)-u_time*1.4,r*9.)); a=smoothstep(.26,.34,r)*smoothstep(1.,.45,r)*(.25+1.2*n*n)*1.25; c=mix(vec3(2.6,1.7,.9),c,smoothstep(.3,.75,r)); }
  o=vec4(c*a*A*clr(length(v_w-u_eye),v_f.y+20.),1.); }`;

/* ---- signs and screens on the houses. kind 0 a sign that hangs down, 1 a sign on the wall, 2 a screen, 3 a picture of light over a roof.
   They belong to a house: when it is infected they turn red, when it is saved they turn blue */
const VS_SIGN = HEAD + BEND + `layout(location=0) in vec2 a; layout(location=1) in vec4 i0; layout(location=2) in vec4 i1; layout(location=3) in vec4 i2; uniform sampler2D u_state; out vec2 v_u; out vec3 v_f,v_w; flat out vec4 v_s,v_k,v_c; flat out vec4 v_d;
void main(){ int id=int(i2.w+.5); v_s=texelFetch(u_state,ivec2(id%${STATE},(id/${STATE})*2),0); vec4 x=texelFetch(u_state,ivec2(id%${STATE},(id/${STATE})*2+1),0); float yaw=i0.w+(i1.w>2.5?u_time*.35:0.),c=cos(yaw),s=sin(yaw); vec3 p=vec3(a.x*i1.x*c,a.y*i1.y+x.x,-a.x*i1.x*s); v_u=a+.5; v_k=vec4(i1.w,i1.z,i1.x/i1.y,fract(i0.x*.137+i0.z*.071)); v_c=vec4(i2.rgb,1.); v_d=vec4(dark(i0.xz,fract(i0.x*.137)),x.z); v_f=i0.xyz+p; v_w=bend(i0.xyz)+frame(i0.xyz)*(p*vec3(1.,u_flip,1.)); gl_Position=u_vp*vec4(v_w,1.); }`;
const FS_SIGN = HEAD + NOISE + `in vec2 v_u; in vec3 v_f,v_w; flat in vec4 v_s,v_k,v_c,v_d; uniform sampler2D u_text; uniform float u_wide[${WORDS}]; uniform int u_pass; out vec4 o;
float word(float row,vec2 q){return q.x<0.||q.x>1.||q.y<0.||q.y>1.?0.:texture(u_text,vec2(q.x*u_wide[int(row)],(row+1.-q.y)/${WORDS}.)).r;}
void main(){ int k=int(v_k.x+.5); if((k==3)!=(u_pass==1)) discard; vec2 u=v_u; if(!gl_FrontFacing&&k!=2) u.x=1.-u.x; float sd=v_k.w,own=smoothstep(.45,.75,v_d.z),inf=max(v_s.x,own)*(1.-v_s.w),dk=max(v_s.y,v_d.x*.9)*(1.-own),heal=v_s.w,t=u_time; vec3 c=v_c.rgb; vec3 bad=vec3(2.4,.16,.10); c=mix(mix(c,bad,smoothstep(.2,.8,inf)),vec3(.25,1.1,1.7),heal); vec2 fu=fwidth(u); vec3 r;
  if(k<2){ vec2 q=k==0?vec2(1.-u.y,u.x):u; if(k==0) q=vec2(1.-u.y,u.x); float as=k==0?1./v_k.z:v_k.z; vec2 b=min(u,1.-u)/max(fu*1.6,vec2(1e-4)); float bd=1.-smoothstep(0.,1.6,min(b.x,b.y)-.6); float w=word(v_k.y,(q-vec2(.07,.14))/vec2(.86,.72)); float on=.92+.08*sin(t*9.+sd*50.); on*=1.-step(.965,h21(vec2(floor(t*7.),sd*91.)))*.75; if(inf>.4) on*=step(.35,h21(vec2(floor(t*8.),sd*37.)))*.7+.3; r=vec3(.006,.008,.014)+c*(w*1.55+bd*.75)*on; }
  else { float as=v_k.z; vec2 p=vec2(u.x*as,u.y)*7.; int m=int(floor(sd*5.)); float a=0.; vec3 c2=c;
    if(inf>.35){ float gl=step(.8,h21(vec2(floor(u.y*14.),floor(t*9.)))); vec2 q=vec2(fract(u.x*1.0+t*.12+gl*.3),(u.y-.5)*as*.9+.5); a=word(v_d.w>.5?v_d.w:inf>.6?0.:2.,vec2(q.x*1.12-.06,q.y))*1.7+step(.86,h21(vec2(floor(u.x*40.),floor(u.y*24.))+floor(t*12.)))*.35+.06; }
    else if(heal>.5){ vec2 q=(u-.5)*vec2(as,1.)*2.4; float d=max(abs(q.x)*1.05+max(-q.y,0.)*.55,abs(q.y))-.72; a=(1.-smoothstep(.0,.06,abs(d)))*1.2+(1.-smoothstep(.05,.10,abs(abs(q.x-.02)*.9-(q.y+.28)-.04*0.)))*step(-.32,q.y)*step(q.y,.30)*step(-.34,q.x)*step(q.x,.52)*1.1+.05; }
    else if(m==0){ float x=floor(u.x*18.),h=.15+.75*noise(vec2(x*.7,t*1.6))*(.6+.4*sin(t*2.+x*.5)); a=step(u.y,h)*step(.2,fract(u.x*18.))*step(.25,fract(u.y*22.))*(.35+u.y); c2=mix(c,vec3(1.8,.5,1.2),u.y); }
    else if(m==1){ float row=floor(u.y*16.+t*1.4),x=u.x*30.; a=step(h21(vec2(row,3.)),.85)*step(u.x,.25+.7*h21(vec2(row,7.)))*step(.3,h21(vec2(floor(x),row)))*step(.35,fract(u.y*16.+t*1.4))*.75; }
    else if(m==2){ vec2 q=(u-.5)*vec2(as,1.)*2.3; float d=dot(q,q); if(d<1.){ vec3 n=vec3(q,sqrt(1.-d)); float lo=atan(n.x,n.z)+t*.4,la=asin(n.y); vec2 g=vec2(lo*7.,la*8.),f=fract(g)-.5; float ln=step(.46,fbm(vec2(lo*1.3,la*1.7)+4.)); a=exp(-dot(f,f)*9.)*(.25+ln*1.5)*(.4+n.z*.8)+pow(1.-n.z,3.)*.8; } else a=exp(-(sqrt(d)-1.)*9.)*.35; }
    else if(m==3){ for(int i=0;i<3;i++){ float fi=float(i),y=.5+(.12+.10*fi)*sin(u.x*(7.+fi*3.)+t*(1.4+fi*.5)+sd*9.)*sin(t*.6+fi); a+=(1.-smoothstep(.008,.03,abs(u.y-y)))*(.9-.2*fi); } a+=step(.96,fract(u.x*8.))*.15+step(.96,fract(u.y*6.))*.15; }
    else { vec2 q=u*vec2(as,1.)*1.; float w=word(v_k.y,(u-vec2(.06,.36))/vec2(.88,.30)); a=w*1.4+step(.5,fract((u.x+u.y*.4)*6.-t*.5))*step(u.y,.22)*.5+step(.5,fract((u.x-u.y*.4)*6.+t*.5))*step(.80,u.y)*.5; }
    a*=.80+.20*sin(u.y*180.*(1.-smoothstep(.2,.6,fu.y*28.))); vec2 b=min(u,1.-u); a+=1.-smoothstep(.0,.012,min(b.x,b.y)-.004); r=c2*a*1.15+(k==2?vec3(.004,.007,.014)+c*.022:vec3(0.)); }
  r*=(1.-dk*.9)*(1.+1.6*v_d.y); r*=1.-xr(v_f.xz)*.88; if(k==3){ r*=.62*(.85+.15*step(.08,fract(u_time*1.7+sd))); o=vec4(r*clr(length(v_w-u_eye),v_f.y),1.); } else o=put(r,v_w,v_f.y); }`;
/* ---- cars, near: a dark body with lights in front, behind and along the side */
const VS_CARBOX = HEAD + BEND + QUEUE + `layout(location=0) in vec4 a; layout(location=1) in vec3 an; layout(location=2) in vec4 i0; layout(location=3) in vec4 i1; out vec3 v_f,v_w,v_n,v_l,v_ln; flat out vec3 v_k;
void main(){ vec2 w; float s=queue(fract(i1.z+u_time*i1.y/i1.x)*i1.x,i0,w); vec3 p=vec3(i0.x+i0.z*s,0.,i0.y+i0.w*s); vec2 d=i0.zw; v_l=a.xyz; v_ln=an; v_k=vec3(i1.w,i1.z,w.x); vec3 q=vec3(a.x*d.x-a.z*d.y,a.y,a.x*d.y+a.z*d.x),n=vec3(an.x*d.x-an.z*d.y,an.y,an.x*d.y+an.z*d.x); mat3 F=frame(p); v_f=p+q; v_w=bend(p)+F*(q*vec3(1.,u_flip,1.)); v_n=F*n; gl_Position=u_vp*vec4(v_w,1.); if(length(v_w-u_eye)>260.||w.y<.5) gl_Position=vec4(2.,2.,2.,1.); }`;
const FS_CARBOX = HEAD + NOISE + LIGHT + BEND + `in vec3 v_f,v_w,v_n,v_l,v_ln; flat in vec3 v_k; out vec4 o;
void main(){ vec3 N=normalize(v_n),E=normalize(u_eye-v_w); float fr=pow(1.-max(dot(N,E),0.),3.); mat3 F=frame(v_f); vec3 ef=transpose(F)*E,nf=transpose(F)*N; vec3 lm=lamps(v_f,nf,ef,1.); float top=step(.82,v_l.y); vec3 c=mix(vec3(.05,.055,.07),vec3(.012,.016,.024),top)*(.5+lm*2.+day(N)*2.)+vec3(.05,.12,.22)*fr; vec3 nc=v_k.x<.5?vec3(.2,.8,1.3):v_k.x<1.5?vec3(1.3,.3,.9):vec3(.3,1.3,.9);
  if(abs(v_ln.x)>.5&&v_l.y<.8){ float z=smoothstep(.30,.42,abs(v_l.z)); c+=(v_ln.x>0.?vec3(3.2,3.4,3.6):vec3(2.8,.16,.08)*(1.+1.6*v_k.z))*z*step(.38,v_l.y)*step(v_l.y,.66)+(v_ln.x<0.?vec3(1.2,.06,.03):vec3(0.))*step(.46,v_l.y)*step(v_l.y,.56); } if(abs(v_ln.z)>.5) c+=nc*line(abs(v_l.y-.20),.025,.02)*1.1; c=mix(c,vec3(.01,.06,.11)+vec3(.05,.3,.5)*fr,xr(v_f.xz)); o=put(c,v_w,v_f.y); }`;
/* ---- street lamps and the red lights on the roofs: fixed points. a.w: 0 warm, 1 cool, 2 red and blinking */
const VS_LAMP = HEAD + BEND + `layout(location=0) in vec4 a; uniform float u_px,u_dawn; out vec4 v_c; void main(){ gl_Position=u_vp*vec4(bend(a.xyz),1.); float w=gl_Position.w,b=a.w>1.5?.15+.85*step(.5,fract(u_time*.55+fract(a.x*.37+a.z*.11))):1.; v_c=vec4(a.w<.5?vec3(1.35,.78,.34):a.w<1.5?vec3(.45,.85,1.25):vec3(2.4,.16,.10),b*(1.-.8*u_dawn)*(1.-xr(a.xz)*.85)*mix(.42,1.,smoothstep(300.,60.,w))*clr(w,a.y)); vec3 dn=dark(a.xz,fract(a.x*.37+a.z*.11)); v_c.a*=1.-dn.x*.96+dn.y*2.; gl_PointSize=clamp(u_px*mix(1.5,3.0,smoothstep(200.,30.,w))/w,1.2,90.); }`;

/* ---- the last picture */
const FS_DOWN = `#version 300 es
precision highp float; in vec2 v; uniform sampler2D u_t; uniform vec2 u_px; uniform float u_first; out vec4 o; vec3 s(float x,float y){return min(texture(u_t,v+vec2(x,y)*u_px).rgb,vec3(40.));}
void main(){ vec3 a=s(-1.,-1.)+s(1.,-1.)+s(-1.,1.)+s(1.,1.),b=s(-2.,-2.)+s(2.,-2.)+s(-2.,2.)+s(2.,2.),c=s(0.,-2.)+s(-2.,0.)+s(2.,0.)+s(0.,2.),d=s(0.,0.); vec3 r=a*.125+b*.03125+c*.0625+d*.125; if(u_first>.5){ float l=max(r.r,max(r.g,r.b)); r*=max(l-.55,0.)/max(l,1e-3)*1./(1.+l*.06); } o=vec4(r,1.); }`;
const FS_UP = `#version 300 es
precision highp float; in vec2 v; uniform sampler2D u_t; uniform vec2 u_px; uniform float u_k; out vec4 o; vec3 s(float x,float y){return texture(u_t,v+vec2(x,y)*u_px).rgb;}
void main(){ vec3 r=s(0.,0.)*4.+(s(-1.,0.)+s(1.,0.)+s(0.,-1.)+s(0.,1.))*2.+s(-1.,-1.)+s(1.,-1.)+s(-1.,1.)+s(1.,1.); o=vec4(r/16.*u_k,1.); }`;
const FS_LAST = `#version 300 es
precision highp float; in vec2 v; uniform sampler2D u_t,u_b,u_s1,u_s2; uniform vec2 u_lens; uniform float u_time,u_fade,u_white,u_asp,u_bloom,u_ca; uniform vec4 u_shock[3]; out vec4 o;
float h(vec2 p){vec3 q=fract(vec3(p.xyx)*.1031);q+=dot(q,q.yzx+33.33);return fract((q.x+q.y)*q.z);}
vec3 film(vec3 x){return clamp((x*(2.51*x+.03))/(x*(2.43*x+.59)+.14),0.,1.);}
void main(){ vec2 u=v,c=v-.5; for(int i=0;i<3;i++){ if(u_shock[i].w<=0.) continue; vec2 d=(v-u_shock[i].xy)*vec2(u_asp,1.); float l=length(d),q=l-u_shock[i].z; u-=d/max(l,.001)*exp(-q*q*900.)*u_shock[i].w*.022/vec2(u_asp,1.); }
  float ca=(.0008+u_ca*.004)*dot(c,c)*4.; vec3 x=vec3(texture(u_t,u+c*ca).r,texture(u_t,u).g,texture(u_t,u-c*ca).b),b=texture(u_b,u).rgb; if(u_lens.y>0.){ float d=texture(u_t,u).a,k=d>1400.?0.:clamp((abs(d-u_lens.x)-u_lens.x*.18)/max(d,1.)*u_lens.y,0.,1.); x=mix(mix(x,texture(u_s1,u).rgb,smoothstep(0.,.45,k)),texture(u_s2,u).rgb,smoothstep(.4,1.,k)); } x+=b*u_bloom; x*=1.-dot(c*vec2(1.,.9),c)*.75; { float m=max(x.r,max(x.g,x.b))+1e-4; vec3 y=film(x*1.05); x=mix(y,x/m*film(vec3(m*1.05)).r,.78); } x=pow(x,vec3(1./2.2)); x=mix(x,x*x*(3.-2.*x),.28); x+=(h(gl_FragCoord.xy+fract(u_time)*91.)-.5)*.016; x=mix(x,vec3(1.),u_white)*u_fade; o=vec4(x,1.); }`;

/* ---------------------------------------------------------------- shapes */
/* part: the fourth number of a corner, so that a shader can tell the pieces of one thing apart */
class Shape {
  constructor() { this.v = []; this.i = []; }
  add(p, n, part = 0) { this.v.push(...p, part, ...n); return this.v.length / 7 - 1; }
  /* a surface from f(u, w) = [place, normal, part] with a x b fields */
  net(a, b, f) { const s = this.v.length / 7; for (let j = 0; j <= b; j++) for (let i = 0; i <= a; i++) { const [p, n, k = 0] = f(i / a, j / b); this.add(p, n, k); } for (let j = 0; j < b; j++) for (let i = 0; i < a; i++) { const k = s + j * (a + 1) + i; this.i.push(k, k + 1, k + a + 1, k + 1, k + a + 2, k + a + 1); } return this; }
  box(c, s, part = 0) { for (const [n, u, w] of [[[1, 0, 0], [0, 1, 0], [0, 0, 1]], [[-1, 0, 0], [0, 0, 1], [0, 1, 0]], [[0, 1, 0], [0, 0, 1], [1, 0, 0]], [[0, -1, 0], [1, 0, 0], [0, 0, 1]], [[0, 0, 1], [1, 0, 0], [0, 1, 0]], [[0, 0, -1], [0, 1, 0], [1, 0, 0]]]) this.net(1, 1, (a, b) => [[0, 1, 2].map(k => c[k] + (n[k] * .5 + u[k] * (a - .5) + w[k] * (b - .5)) * s[k]), n, part]); return this; }
  ball(r, a = 28, b = 18) { return this.net(a, b, (x, y) => { const t = x * TAU, f = y * Math.PI, n = [Math.cos(t) * Math.sin(f), Math.cos(f), Math.sin(t) * Math.sin(f)]; return [V.mul(n, r), n, x]; }); }
  /* part of a ring lying in the x-y plane (flat = false) or on the ground */
  ring(rad, r, { from = 0, to = TAU, a = 56, b = 10, c = [0, 0, 0], flat = false, part = null } = {}) { return this.net(a, b, (x, y) => { const t = from + (to - from) * x, f = y * TAU, k = rad + Math.cos(f) * r, n = [Math.cos(t) * Math.cos(f), Math.sin(t) * Math.cos(f), Math.sin(f)], p = [Math.cos(t) * k, Math.sin(t) * k, Math.sin(f) * r], s = q => flat ? [q[0], q[2], q[1]] : q; return [V.add(c, s(p)), s(n), part ?? x]; }); }
  /* a turned shape: list of [radius, height], optional part */
  turn(P, a = 36) { for (let j = 0; j < P.length - 1; j++) { const [r0, y0, k = 0] = P[j], [r1, y1] = P[j + 1], n = V.norm([y1 - y0, r0 - r1, 0]); this.net(a, 1, (x, y) => { const t = x * TAU, r = r0 + (r1 - r0) * y; return [[Math.cos(t) * r, y0 + (y1 - y0) * y, Math.sin(t) * r], [Math.cos(t) * n[0], n[1], Math.sin(t) * n[0]], k]; }); } return this; }
}
const SHAPES = {
  box: () => new Shape().box([0, .5, 0], [1, 1, 1]), ball: () => new Shape().ball(1), ring: () => new Shape().ring(1, .022, { flat: true, a: 72, b: 6 }), hoop: () => new Shape().ring(1, .07, { flat: true, a: 72, b: 8 }),
  key: () => new Shape().ring(.24, .065, { c: [0, .30, 0], part: 0, a: 28 }).box([0, -.17, 0], [.10, .62, .10]).box([.13, -.40, 0], [.20, .08, .09]).box([.11, -.25, 0], [.16, .08, .09]),
  lock: () => new Shape().box([0, -.02, 0], [1, .84, .34]).box([0, .36, 0], [.86, .10, .30]).box([0, -.40, 0], [.86, .10, .30]).ring(.30, .075, { from: 0, to: Math.PI, c: [0, .62, 0], part: 1, a: 28 }).box([-.30, .52, 0], [.15, .24, .15], 1).box([.30, .52, 0], [.15, .24, .15], 1).turnHole(),
  coin: () => new Shape().turn([[0, .06], [.8, .06, 1], [.86, .06], [1, .09], [1, -.09], [.86, -.06], [.8, -.06, 1], [0, -.06]], 30), letter: () => new Shape().box([0, 0, 0], [1, 1, .035], 1), page: () => new Shape().box([0, 0, 0], [1, 1, .03], 0),
  thin: () => new Shape().ring(1, .006, { flat: true, a: 90, b: 5 }),
  rail: () => new Shape().ring(1, .0032, { flat: true, a: 180, b: 5 }),
  tower: () => new Shape().turn([[.170, 0], [.165, .02, 1], [.150, .025], [.112, .06], [.082, .14], [.060, .28], [.047, .45], [.040, .62], [.041, .74], [.052, .82], [.066, .86, 1], [.066, .872], [.046, .89], [.034, .90, 1], [.030, .925], [.012, .945], [.006, 1], [0, 1.06]], 48),
  dome: () => new Shape().net(56, 18, (x, y) => { const t = x * TAU, f = y * Math.PI / 2, n = [Math.cos(t) * Math.sin(f), Math.cos(f), Math.sin(t) * Math.sin(f)]; return [n, n]; }), band: () => new Shape().net(72, 1, (x, y) => { const t = x * TAU, n = [Math.cos(t), 0, -Math.sin(t)]; return [[n[0], y, n[2]], n, x]; }),
  cone: () => new Shape().net(40, 6, (x, y) => { const t = x * TAU, r = .06 + y * .94; return [[Math.cos(t) * r, y, Math.sin(t) * r], [Math.cos(t), -.3, Math.sin(t)]]; }), wall: () => new Shape().net(1, 1, (x, y) => [[x - .5, y, 0], [0, 0, 1]]), disc: () => new Shape().net(64, 6, (x, y) => { const t = x * TAU; return [[Math.cos(t) * y, 0, Math.sin(t) * y], [0, 1, 0]]; }),
};
/* the hole of the lock, on both sides */
Shape.prototype.turnHole = function () { for (const s of [1, -1]) { this.net(20, 1, (x, y) => { const t = x * TAU * -s; return [[Math.cos(t) * .11 * y, .06 + Math.sin(t) * .11 * y, .176 * s], [0, 0, s], 2]; }); this.net(1, 1, (x, y) => [[(x - .5) * (.08 + .07 * y) * s, .04 - y * .26, .176 * s], [0, 0, s], 2]); } return this; };
const SOLID = { box: 130, ball: 40, ring: 60, hoop: 24, key: 130, lock: 60, coin: 90, letter: 110, page: 110, tower: 1, rail: 4 }, CLEAR = { thin: 60, dome: 16, band: 8, cone: 20, wall: 4, disc: 4, ring: 60, hoop: 30 }, STRIDE = 20;
const MAX = { dots: 1400, rib: 26000, sparks: 5000 };

/* ---------------------------------------------------------------- the engine */
VC.Space = class {
  static get ROOM() { return { SOLID, CLEAR, MAX }; }
  constructor(canvas, q = null) {
    this.canvas = canvas; const gl = this.gl = canvas.getContext('webgl2', { antialias: false, alpha: false, depth: false, powerPreference: 'high-performance' }); if (!gl) throw new Error('WebGL 2 is missing'); this.hdr = !!gl.getExtension('EXT_color_buffer_float') || !!gl.getExtension('EXT_color_buffer_half_float'); gl.getExtension('OES_texture_float_linear');
    this.auto = q === null; this.q = q ?? 0; this.key = ''; this.slow = this.fast = 0; this.avg = 16; this.f = {};
    const P = (v, f) => this.program(v, f); this.p = { space: P(VS_FULL, FS_SPACE), land: P(VS_LAND, FS_LAND), town: P(VS_TOWN, FS_TOWN), dusty: P(PIECES(VS_TOWN), PIECES(FS_TOWN)), tube: P(VS_TUBE, FS_TUBE), man: P(VS_MAN, FS_MAN), pane: P(VS_PANE, FS_PANE), dust: P(VS_DUST, FS_DOT), cloud: P(VS_CLOUD, FS_DOT), cars: P(VS_CARS, FS_DOT), spark: P(VS_SPARK, FS_DOT), glow: P(VS_GLOW, FS_GLOW), rib: P(VS_RIB, FS_RIB), obj: P(VS_OBJ, FS_OBJ), glass: P(VS_OBJ, FS_GLASS), down: P(VS_FULL, FS_DOWN), up: P(VS_FULL, FS_UP), last: P(VS_FULL, FS_LAST), sign: P(VS_SIGN, FS_SIGN), auto: P(VS_CARBOX, FS_CARBOX), lamp: P(VS_LAMP, FS_GLOW) };
    this.none = gl.createVertexArray(); this.spine = new Float32Array((SEG + 1) * ROWS * 4); this.tube = new Float32Array(4 * ROWS * 4); this.rows = 0; this.want = [];
    const buf = (data, use) => { const b = gl.createBuffer(); gl.bindBuffer(gl.ARRAY_BUFFER, b); gl.bufferData(gl.ARRAY_BUFFER, data, use); return b; }; this.buf = buf; { const b = new Shape().box([0, .5, 0], [1, 1, 1]); this.cube = this.mesh(() => { buf(new Float32Array(b.v), gl.STATIC_DRAW); this.at(0, 4, 28, 0); }, b.i); }
    this.solid = this.things(SOLID); this.clear = this.things(CLEAR);
    /* the planet: rings that get wider to the outside */
    { const v = [], id = [], a = 180, b = 110; for (let j = 0; j <= b; j++) { const u = j / b, r = u < .62 ? u / .62 * (CITY + 12) : CITY + 12 + Math.pow((u - .62) / .38, 1.5) * (R * 1.72 - CITY - 12); for (let i = 0; i < a; i++) v.push(Math.cos(i / a * TAU) * r, Math.sin(i / a * TAU) * r); } for (let j = 0; j < b; j++) for (let i = 0; i < a; i++) { const k = j * a + i, n = j * a + (i + 1) % a; id.push(k, n, k + a, n, n + a, k + a); } this.land = this.mesh(() => { buf(new Float32Array(v), gl.STATIC_DRAW); this.at(0, 2, 8, 0); }, id); }
    { const v = [], id = [], m = 22; for (let i = 0; i <= SEG; i++) for (let k = 0; k <= m; k++) v.push(i, k / m * TAU); for (let i = 0; i < SEG; i++) for (let k = 0; k < m; k++) { const a = i * (m + 1) + k; id.push(a, a + m + 1, a + 1, a + 1, a + m + 1, a + m + 2); } this.pipe = this.mesh(() => { buf(new Float32Array(v), gl.STATIC_DRAW); this.at(0, 2, 8, 0); }, id); }
    this.texSpine = this.float(SEG + 1, ROWS); this.texTube = this.float(4, ROWS); this.texState = this.float(STATE, STATE); this.state = new Float32Array(STATE * STATE * 4);
    this.dots = this.dyn(MAX.dots * 8, 8, [[0, 4, 0], [1, 4, 16]]); this.ribs = this.dyn(MAX.rib * 14, 14, [[0, 4, 0], [1, 4, 16], [2, 4, 32], [3, 2, 48]]); this.sparks = this.dyn(MAX.sparks * 12, 12, [[0, 4, 0], [1, 4, 16], [2, 4, 32]]); this.sparkAt = 0; this.sparkNew = null; this.clouds = []; this.kept = new Map(); this.letters(); this.pictures();
    { const v = [], id = [], n = 40; for (let i = 0; i <= n; i++) for (const y of [0, 1]) v.push(i / n - .5, y, 0, 0); for (let i = 0; i < n; i++) id.push(i * 2, i * 2 + 2, i * 2 + 1, i * 2 + 1, i * 2 + 2, i * 2 + 3); this.pane = this.mesh(() => { buf(new Float32Array(v), gl.STATIC_DRAW); this.at(0, 4, 16, 0); }, id); }
  }
  steps() { return [[1, 4, 1, 1], [.88, 4, 1, 1], [.76, 2, .8, 1], [.64, 2, .6, 1], [.5, 0, .4, 1]]; }
  /* slower computers get a lighter picture, and a better one again after a calm time */
  pace(ms) { if (!this.auto || ms > 400) return; this.avg += (ms - this.avg) * .04; if (this.avg > 21.5) { if (++this.slow > 100 && this.q < 4) { this.q++; this.slow = 0; this.avg = 16; this.fast = 0; } } else { this.slow = Math.max(0, this.slow - 2); this.fast++; } }
  better() { if (this.auto && this.q > 0 && this.fast > 2400) { this.q--; this.fast = 0; } }
  program(v, f) { const gl = this.gl, p = gl.createProgram(); for (const [t, s] of [[gl.VERTEX_SHADER, v], [gl.FRAGMENT_SHADER, f]]) { const h = gl.createShader(t); gl.shaderSource(h, s); gl.compileShader(h); if (!gl.getShaderParameter(h, gl.COMPILE_STATUS) && !gl.isContextLost()) { const m = gl.getShaderInfoLog(h), l = +(/0:(\d+)/.exec(m) || [])[1] || 1; throw new Error('shader: ' + m + '\n' + s.split('\n').slice(l - 1, l).join('')); }; gl.attachShader(p, h); } gl.linkProgram(p); if (!gl.getProgramParameter(p, gl.LINK_STATUS) && !gl.isContextLost()) throw new Error('link: ' + gl.getProgramInfoLog(p)); const u = {}, n = gl.getProgramParameter(p, gl.ACTIVE_UNIFORMS) || 0; for (let i = 0; i < n; i++) { const a = gl.getActiveUniform(p, i).name.replace('[0]', ''); u[a] = gl.getUniformLocation(p, a); } return { p, u }; }
  at(i, n, stride, off, div = 0) { const gl = this.gl; gl.enableVertexAttribArray(i); gl.vertexAttribPointer(i, n, gl.FLOAT, false, stride, off); if (div) gl.vertexAttribDivisor(i, div); }
  mesh(fill, index) { const gl = this.gl, vao = gl.createVertexArray(); gl.bindVertexArray(vao); fill(); const b = gl.createBuffer(); gl.bindBuffer(gl.ELEMENT_ARRAY_BUFFER, b); gl.bufferData(gl.ELEMENT_ARRAY_BUFFER, new Uint32Array(index), gl.STATIC_DRAW); gl.bindVertexArray(null); return { vao, n: index.length }; }
  things(room) { const gl = this.gl, o = {}; for (const name in room) { const s = SHAPES[name](), max = room[name], data = new Float32Array(max * STRIDE), g = { data, max, n: 0 }; Object.assign(g, this.mesh(() => { this.buf(new Float32Array(s.v), gl.STATIC_DRAW); this.at(0, 4, 28, 0); this.at(1, 3, 28, 16); g.b = this.buf(data.byteLength, gl.DYNAMIC_DRAW); for (let k = 0; k < 5; k++) this.at(2 + k, 4, STRIDE * 4, k * 16, 1); }, s.i), { count: 0 }); g.idx = s.i.length; o[name] = g; } return o; }
  dyn(size, stride, list) { const gl = this.gl, vao = gl.createVertexArray(); gl.bindVertexArray(vao); const b = this.buf(size * 4, gl.DYNAMIC_DRAW); for (const [i, n, off] of list) this.at(i, n, stride * 4, off); gl.bindVertexArray(null); return { vao, b, data: new Float32Array(size), n: 0 }; }
  float(w, h) { const gl = this.gl, t = gl.createTexture(); gl.bindTexture(gl.TEXTURE_2D, t); gl.texStorage2D(gl.TEXTURE_2D, 1, gl.RGBA32F, w, h); for (const p of [gl.TEXTURE_MIN_FILTER, gl.TEXTURE_MAG_FILTER]) gl.texParameteri(gl.TEXTURE_2D, p, gl.NEAREST); for (const p of [gl.TEXTURE_WRAP_S, gl.TEXTURE_WRAP_T]) gl.texParameteri(gl.TEXTURE_2D, p, gl.CLAMP_TO_EDGE); return { t, w, h }; }
  put(x, data) { const gl = this.gl; gl.bindTexture(gl.TEXTURE_2D, x.t); gl.texSubImage2D(gl.TEXTURE_2D, 0, 0, 0, x.w, x.h, gl.RGBA, gl.FLOAT, data); }
  letters() { const gl = this.gl, N = 2048, L = 96, c = document.createElement('canvas'), x = (c.width = N, c.height = L * WORDS, c.getContext('2d')); this.wide = new Float32Array(WORDS).fill(1); if (x) { x.fillStyle = '#000'; x.fillRect(0, 0, N, L * WORDS); x.fillStyle = '#fff'; x.textBaseline = 'middle'; VC.SIGNS.forEach((t, i) => { x.font = `${i < 5 ? 800 : 700} 78px "Avenir Next","Segoe UI",system-ui,sans-serif`; const w = Math.min(N, x.measureText(t).width); x.fillText(t, 0, i * L + L * .53, N); this.wide[i] = w / N; }); } const t = this.text = gl.createTexture(); gl.bindTexture(gl.TEXTURE_2D, t); if (x) gl.texImage2D(gl.TEXTURE_2D, 0, gl.R8, gl.RED, gl.UNSIGNED_BYTE, c); gl.generateMipmap(gl.TEXTURE_2D); gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.LINEAR_MIPMAP_LINEAR); const a = gl.getExtension('EXT_texture_filter_anisotropic'); if (a) gl.texParameteri(gl.TEXTURE_2D, a.TEXTURE_MAX_ANISOTROPY_EXT, 4); }

  /* the pictures of the real console (screens.js); until they are read, the screens are dark */
  pictures() { const gl = this.gl; this.pics = {}; for (const k in VC.ConsolePics || {}) { const t = this.pics[k] = gl.createTexture(); gl.bindTexture(gl.TEXTURE_2D, t); gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA, 1, 1, 0, gl.RGBA, gl.UNSIGNED_BYTE, new Uint8Array([6, 8, 14, 255])); gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.LINEAR); if (typeof Image === 'undefined') continue; const im = new Image(); im.onload = () => { if (gl.isContextLost()) return; gl.bindTexture(gl.TEXTURE_2D, t); gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA, gl.RGBA, gl.UNSIGNED_BYTE, im); gl.generateMipmap(gl.TEXTURE_2D); gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.LINEAR_MIPMAP_LINEAR); for (const p of [gl.TEXTURE_WRAP_S, gl.TEXTURE_WRAP_T]) gl.texParameteri(gl.TEXTURE_2D, p, gl.CLAMP_TO_EDGE); const a = gl.getExtension('EXT_texture_filter_anisotropic'); if (a) gl.texParameteri(gl.TEXTURE_2D, a.TEXTURE_MAX_ANISOTROPY_EXT, 8); this.seen = (this.seen || 0) + 1; }; im.src = VC.ConsolePics[k]; } }
  screens() { const gl = this.gl; if (!this.panes.length) return; const u = this.use(this.p.pane); gl.bindVertexArray(this.pane.vao); for (const p of this.panes) { if (p.show < .004 || !this.pics[p.pic]) continue; gl.activeTexture(gl.TEXTURE0); gl.bindTexture(gl.TEXTURE_2D, this.pics[p.pic]); gl.uniform1i(u.u_pic, 0); gl.uniform4f(u.u_pa, ...p.at, p.yaw); gl.uniform4f(u.u_pb, p.w, p.h, p.curve, p.show); gl.uniform1f(u.u_bright, p.bright ?? 1); gl.drawElements(gl.TRIANGLES, this.pane.n, gl.UNSIGNED_INT, 0); } }

  /* ------------------------------------------------------------ the city and the bodies of the attackers */
  loadTown(w) {
    const gl = this.gl, d = [], v = [], ix = []; for (const b of w.boxes) d.push(b.x, b.z, b.w, b.d, b.h, b.seed, b.id, b.style, b.y, b.top, b.cut || 0, b.taper || 1, b.t0 || 0, b.t1 || 0, b.roof || 0, b.hue || 0);
    /* a tower with eight sides, five rows high, with a roof and a floor */
    { const P = [[1, 1, 0, 1], [1, 1, 1, 0], [-1, 1, 1, 0], [-1, 1, 0, 1], [-1, -1, 0, 1], [-1, -1, 1, 0], [1, -1, 1, 0], [1, -1, 0, 1]], h = Math.SQRT1_2, NN = [[h, h], [0, 1], [-h, h], [-1, 0], [-h, -h], [0, -1], [h, -h], [1, 0]], put = (p, y, n, u) => { v.push(...p, y, ...n, u); return v.length / 9 - 1; };
      for (let k = 0; k < 8; k++) { const p = P[k], q = P[(k + 1) % 8], [x, z] = NN[k]; for (let r = 0; r < 5; r++) { const a = put(p, r / 4, [x, 0, z], 1); put(q, r / 4, [x, 0, z], -1); if (r) ix.push(a - 2, a - 1, a, a - 1, a + 1, a); } } for (const [y, s] of [[1, 1], [0, -1]]) { const m = put([0, 0, 0, 0], y, [0, s, 0], 0), f = P.map(p => put(p, y, [0, s, 0], 1)); for (let k = 0; k < 8; k++) ix.push(m, f[k], f[(k + 1) % 8]); } }
    this.town = this.mesh(() => { this.buf(new Float32Array(v), gl.STATIC_DRAW); this.at(0, 4, 36, 0); this.at(1, 4, 36, 16); this.at(6, 1, 36, 32); this.buf(new Float32Array(d), gl.STATIC_DRAW); for (let k = 0; k < 4; k++) this.at(2 + k, 4, 64, k * 16, 1); }, ix); this.townN = w.boxes.length;
    const t = this.soft = gl.createTexture(), n = w.softSize; gl.bindTexture(gl.TEXTURE_2D, t); gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA, n, n, 0, gl.RGBA, gl.UNSIGNED_BYTE, w.soft); for (const p of [gl.TEXTURE_WRAP_S, gl.TEXTURE_WRAP_T]) gl.texParameteri(gl.TEXTURE_2D, p, gl.CLAMP_TO_EDGE); gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.LINEAR);
    this.cars = this.points(new Float32Array(w.cars), 8, [[0, 4, 0], [1, 4, 16]]); this.lampPts = this.points(new Float32Array(w.lamps), 4, [[0, 4, 0]]);
    const flat = (list, stride) => { const b = this.buf(new Float32Array(list), gl.STATIC_DRAW); return [b, list.length / stride]; };
    this.signs = this.mesh(() => { this.buf(new Float32Array([-.5, -.5, .5, -.5, .5, .5, -.5, .5]), gl.STATIC_DRAW); this.at(0, 2, 8, 0); this.signN = flat(w.signs, 12)[1]; for (let k = 0; k < 3; k++) this.at(1 + k, 4, 48, k * 16, 1); }, [0, 1, 2, 0, 2, 3]);
    const car = new Shape().box([0, .44, 0], [3.5, .56, 1.56]).box([-.2, .95, 0], [1.9, .50, 1.34], 1); this.autos = this.mesh(() => { this.buf(new Float32Array(car.v), gl.STATIC_DRAW); this.at(0, 4, 28, 0); this.at(1, 3, 28, 16); this.autoN = flat(w.cars, 8)[1]; for (let k = 0; k < 2; k++) this.at(2 + k, 4, 32, k * 16, 1); }, car.i);
  }
  points(data, stride, list) { const gl = this.gl, vao = gl.createVertexArray(); gl.bindVertexArray(vao); this.buf(data, gl.STATIC_DRAW); for (const [i, n, off] of list) this.at(i, n, stride * 4, off); gl.bindVertexArray(null); return { vao, n: data.length / stride }; }
  /* a new tube; pts = how much dust it carries */
  slot(pts) { if (this.rows >= ROWS) throw new Error('no tube left'); this.want.push(pts); return this.rows++; }
  /* once, when all attackers are built: gives the dust its places. The order is mixed, so that a lighter picture can draw the first part only */
  seal() { const rnd = VC.rng(7), L = []; this.want.forEach((n, r) => { for (let i = 0; i < n; i++) L.push([r, rnd() * (SEG - .01), rnd() * TAU, rnd()]); }); for (let i = L.length - 1; i > 0; i--) { const j = Math.floor(rnd() * (i + 1)); [L[i], L[j]] = [L[j], L[i]]; } this.dust = this.points(new Float32Array(L.flat()), 4, [[0, 4, 0]]); }

  /* ------------------------------------------------------------ one frame: collect */
  begin() { this.men = []; this.panes = []; for (const s of [this.solid, this.clear]) for (const k in s) s[k].n = 0; this.dots.n = this.ribs.n = 0; this.clouds.length = 0; }
  thing(set, name, p, q, s, c, a, kind, x, y, seed) { const g = set[name]; if (g.n >= g.max) return; const d = g.data, o = g.n++ * STRIDE; d[o] = p[0]; d[o + 1] = p[1]; d[o + 2] = p[2]; d[o + 3] = 0; d[o + 4] = q[0]; d[o + 5] = q[1]; d[o + 6] = q[2]; d[o + 7] = q[3]; if (typeof s === 'number') d[o + 8] = d[o + 9] = d[o + 10] = s; else { d[o + 8] = s[0]; d[o + 9] = s[1]; d[o + 10] = s[2]; } d[o + 11] = kind; d[o + 12] = c[0]; d[o + 13] = c[1]; d[o + 14] = c[2]; d[o + 15] = a; d[o + 16] = x; d[o + 17] = y; d[o + 18] = seed; }
  obj(name, p, q, s, c, kind = 2, glow = 0, gone = 0, seed = .5) { if (gone < 1) this.thing(this.solid, name, p, q, s, c, 1, kind, glow, gone, seed); }
  glass(name, p, q, s, c, a, kind, x = 0, y = 0, seed = 0) { if (a > .002) this.thing(this.clear, name, p, q, s, c, a, kind, x, y, seed); }
  dot(x, y, z, size, r, g, b, a = 1) { const D = this.dots; if (D.n >= MAX.dots || a <= .002) return; const o = D.n++ * 8, d = D.data; d[o] = x; d[o + 1] = y; d[o + 2] = z; d[o + 3] = size; d[o + 4] = r; d[o + 5] = g; d[o + 6] = b; d[o + 7] = a; }
  /* w and a may be functions of the way along the ribbon (0..1); flow > 0 lets light run through it */
  line(P, w, c, a = 1, flow = 0) { const D = this.ribs, d = D.data, m = P.length; if (m < 2 || D.n + m * 2 + 2 > MAX.rib) return; for (let i = 0; i < m; i++) { const u = i / (m - 1), p = P[i], q = i < m - 1 ? P[i + 1] : [2 * p[0] - P[i - 1][0], 2 * p[1] - P[i - 1][1], 2 * p[2] - P[i - 1][2]], W = typeof w === 'function' ? w(u) : w, A = typeof a === 'function' ? a(u) : a; for (const s of i === 0 ? [-1, -1, 1] : i === m - 1 ? [-1, 1, 1] : [-1, 1]) { const o = D.n++ * 14; d[o] = p[0]; d[o + 1] = p[1]; d[o + 2] = p[2]; d[o + 3] = s; d[o + 4] = q[0]; d[o + 5] = q[1]; d[o + 6] = q[2]; d[o + 7] = W; d[o + 8] = c[0]; d[o + 9] = c[1]; d[o + 10] = c[2]; d[o + 11] = A; d[o + 12] = flow ? .0002 + u * flow : 0; d[o + 13] = this.scale || 1; } } }
  spark(p, v, c, size, life, now) { const D = this.sparks, i = this.sparkAt++ % MAX.sparks, o = i * 12, d = D.data; d[o] = p[0]; d[o + 1] = p[1]; d[o + 2] = p[2]; d[o + 3] = now; d[o + 4] = v[0]; d[o + 5] = v[1]; d[o + 6] = v[2]; d[o + 7] = life; d[o + 8] = c[0]; d[o + 9] = c[1]; d[o + 10] = c[2]; d[o + 11] = size; this.sparkNew = true; }
  /* o: kind, c [x, y, z, size], par [4], col [r, g, b, how much], g [gone, extra, point size], shape (places from VC.Clouds), n */
  cloud(o) { if (o.col[3] > .003 && o.g[0] < 1) this.clouds.push(o); }
  camera(eye, look, fov, up = [0, 1, 0], asp = (this.canvas.clientWidth || 16) / (this.canvas.clientHeight || 9)) { const f = V.norm(V.sub(look, eye)), r = V.norm(V.cross(f, up)), u = V.cross(r, f), t = Math.tan(fov / 2), n = 1.2, z = 4200, k = 1 / (n - z); Object.assign(this, { eye, look, fov, up, f, r, u, tan: [t * asp, t], scale: .5 / t, asp }); this.f3 = f; const P = [1 / (t * asp), 0, 0, 0, 0, 1 / t, 0, 0, 0, 0, (z + n) * k, -1, 0, 0, 2 * z * n * k, 0], M = [r[0], u[0], -f[0], 0, r[1], u[1], -f[1], 0, r[2], u[2], -f[2], 0, -V.dot(r, eye), -V.dot(u, eye), V.dot(f, eye), 1], o = this.vp = new Float32Array(16); for (let c = 0; c < 4; c++) for (let i = 0; i < 4; i++) o[c * 4 + i] = P[i] * M[c * 4] + P[4 + i] * M[c * 4 + 1] + P[8 + i] * M[c * 4 + 2] + P[12 + i] * M[c * 4 + 3]; }
  /* a place of the map on the screen, in points of the page */
  project(p) { const [x, y, z] = bend(p), m = this.vp, w = m[3] * x + m[7] * y + m[11] * z + m[15]; if (w < 1) return null; return { x: ((m[0] * x + m[4] * y + m[8] * z + m[12]) / w * .5 + .5) * this.canvas.clientWidth, y: (.5 - (m[1] * x + m[5] * y + m[9] * z + m[13]) / w * .5) * this.canvas.clientHeight, w }; }

  /* ------------------------------------------------------------ one frame: draw */
  size() {
    const gl = this.gl, c = this.canvas, [k, ms] = this.steps()[this.q], dpr = Math.min(window.devicePixelRatio || 1, 2), most = 1920 * 1200, px = c.clientWidth * c.clientHeight * dpr * dpr, s = dpr * Math.min(1, Math.sqrt(most / Math.max(px, 1))) * k, W = Math.max(16, Math.round(c.clientWidth * s)), H = Math.max(16, Math.round(c.clientHeight * s)), key = [W, H, ms].join(); if (key === this.key) return; this.key = key; c.width = W; c.height = H; this.W = W; this.H = H;
    for (const t of this.made || []) gl.deleteTexture(t); for (const f of this.fbs || []) gl.deleteFramebuffer(f); for (const r of this.rbs || []) gl.deleteRenderbuffer(r); this.made = []; this.fbs = []; this.rbs = []; const F = this.hdr ? gl.RGBA16F : gl.RGBA8, T = this.hdr ? gl.HALF_FLOAT : gl.UNSIGNED_BYTE;
    const tex = (w, h) => { const t = gl.createTexture(); gl.bindTexture(gl.TEXTURE_2D, t); gl.texImage2D(gl.TEXTURE_2D, 0, F, w, h, 0, gl.RGBA, T, null); for (const p of [gl.TEXTURE_MIN_FILTER, gl.TEXTURE_MAG_FILTER]) gl.texParameteri(gl.TEXTURE_2D, p, gl.LINEAR); for (const p of [gl.TEXTURE_WRAP_S, gl.TEXTURE_WRAP_T]) gl.texParameteri(gl.TEXTURE_2D, p, gl.CLAMP_TO_EDGE); const f = gl.createFramebuffer(); gl.bindFramebuffer(gl.FRAMEBUFFER, f); gl.framebufferTexture2D(gl.FRAMEBUFFER, gl.COLOR_ATTACHMENT0, gl.TEXTURE_2D, t, 0); this.made.push(t); this.fbs.push(f); return { t, f, w, h }; };
    this.full = tex(W, H); const rb = (fmt, at) => { const r = gl.createRenderbuffer(); gl.bindRenderbuffer(gl.RENDERBUFFER, r); if (ms) gl.renderbufferStorageMultisample(gl.RENDERBUFFER, Math.min(ms, gl.getParameter(gl.MAX_SAMPLES) || 4), fmt, W, H); else gl.renderbufferStorage(gl.RENDERBUFFER, fmt, W, H); gl.framebufferRenderbuffer(gl.FRAMEBUFFER, at, gl.RENDERBUFFER, r); this.rbs.push(r); }; if (ms) { this.ms = gl.createFramebuffer(); this.fbs.push(this.ms); gl.bindFramebuffer(gl.FRAMEBUFFER, this.ms); rb(F, gl.COLOR_ATTACHMENT0); rb(gl.DEPTH_COMPONENT24, gl.DEPTH_ATTACHMENT); } else { this.ms = null; gl.bindFramebuffer(gl.FRAMEBUFFER, this.full.f); rb(gl.DEPTH_COMPONENT24, gl.DEPTH_ATTACHMENT); }
    this.down = []; let w = W, h = H; for (let i = 0; i < 6; i++) { w = Math.max(2, w >> 1); h = Math.max(2, h >> 1); this.down.push(tex(w, h)); } this.soft1 = tex(W >> 1, H >> 1); this.soft2 = tex(W >> 2, H >> 2); this.soft3 = tex(W >> 3, H >> 3);
  }
  use(p) { const gl = this.gl, u = p.u, f = this.f0; gl.useProgram(p.p); const F = (n, v) => { if (u[n]) gl.uniform1f(u[n], v); }, T = (n, v) => { if (u[n]) gl.uniform3fv(u[n], v); }; if (u.u_vp) gl.uniformMatrix4fv(u.u_vp, false, this.vp); T('u_eye', this.eye); F('u_time', f.time); F('u_dawn', f.dawn); F('u_gold', f.gold || 0); F('u_threat', f.threat); F('u_pulse', f.pulse); F('u_net', f.net); F('u_aurora', f.aurora); F('u_flip', this.flip); if (u.u_fog) gl.uniform4fv(u.u_fog, f.fog); if (u.u_ray) gl.uniform2fv(u.u_ray, f.ray); if (u.u_zn) gl.uniform4fv(u.u_zn, this.zn); if (u.u_za) gl.uniform4fv(u.u_za, this.za); if (u.u_pass) gl.uniform1i(u.u_pass, 0); F('u_px', this.vh * this.scale); T('u_sun', f.sun); T('u_f', this.f3); T('u_r', this.r); T('u_u', this.u); if (u.u_tan) gl.uniform2fv(u.u_tan, this.tan); if (u.u_res) gl.uniform2f(u.u_res, this.vw, this.vh); if (u.u_lp) { gl.uniform4fv(u.u_lp, this.lp); gl.uniform3fv(u.u_lc, this.lc); } if (u.u_ck) { gl.uniform4fv(u.u_ck, this.ck); gl.uniform3fv(u.u_cc, this.cc); } if (u.u_rg) { gl.uniform4fv(u.u_rg, this.rg); gl.uniform4fv(u.u_rc, this.rc); } if (u.u_dp) { gl.uniform4fv(u.u_dp, this.dp); gl.uniform4fv(u.u_dc, this.dc); } let k = 0; for (const [n, t] of [['u_soft', this.soft], ['u_state', this.texState.t], ['u_spine', this.texSpine.t], ['u_tube', this.texTube.t], ['u_text', this.text]]) if (u[n]) { gl.activeTexture(gl.TEXTURE0 + k); gl.bindTexture(gl.TEXTURE_2D, t); gl.uniform1i(u[n], k++); } if (u.u_wide) gl.uniform1fv(u.u_wide, this.wide); return u; }
  all(set) { const gl = this.gl; for (const k in set) { const g = set[k]; if (!g.n) continue; gl.bindVertexArray(g.vao); gl.drawElementsInstanced(gl.TRIANGLES, g.idx, gl.UNSIGNED_INT, 0, g.n); } }
  /* places of a figure plus four random numbers, kept on the card */
  figure(shape, n) { let c = this.kept.get(shape); if (c) return c; const gl = this.gl, m = shape ? shape.length / 4 : n, s = new Float32Array(m * 4), rnd = VC.rng(m); for (let i = 0; i < s.length; i++) s[i] = rnd(); const vao = gl.createVertexArray(); gl.bindVertexArray(vao); if (shape) { this.buf(shape, gl.STATIC_DRAW); this.at(0, 4, 16, 0); } this.buf(s, gl.STATIC_DRAW); this.at(1, 4, 16, 0); gl.bindVertexArray(null); c = { vao, n: m }; this.kept.set(shape, c); return c; }
  /* everything solid; flip = -1 draws it upside down under the streets, that is what the wet ground mirrors */
  bodies(near) { const gl = this.gl; for (const p of this.pieces ? [this.p.town, this.p.dusty] : [this.p.town]) { this.use(p); gl.bindVertexArray(this.town.vao); gl.drawElementsInstanced(gl.TRIANGLES, this.town.n, gl.UNSIGNED_INT, 0, this.townN); } this.use(this.p.tube); gl.bindVertexArray(this.pipe.vao); gl.drawElementsInstanced(gl.TRIANGLES, this.pipe.n, gl.UNSIGNED_INT, 0, this.rows); this.use(this.p.obj); this.all(this.solid); this.use(this.p.sign); gl.bindVertexArray(this.signs.vao); gl.drawElementsInstanced(gl.TRIANGLES, 6, gl.UNSIGNED_INT, 0, this.signN); if (near) { this.use(this.p.auto); gl.bindVertexArray(this.autos.vao); gl.drawElementsInstanced(gl.TRIANGLES, this.autos.n, gl.UNSIGNED_INT, 0, this.autoN); } }
  lights(part, all) { const gl = this.gl, n = (g, k = part) => { gl.bindVertexArray(g.vao); gl.drawArrays(gl.POINTS, 0, Math.floor(g.n * k)); }; if (all) { this.use(this.p.cars); n(this.cars); this.use(this.p.dust); n(this.dust); } this.use(this.p.lamp); n(this.lampPts, 1);
    if (this.clouds.length && all) { const u = this.use(this.p.cloud); for (const c of this.clouds) { const g = this.figure(c.shape || null, 12000); gl.uniform1i(u.u_kind, c.kind); gl.uniform4fv(u.u_c, c.c); gl.uniform4fv(u.u_par, c.par || [0, 0, 0, 0]); gl.uniform4fv(u.u_col, c.col); gl.uniform3fv(u.u_g, c.g); gl.bindVertexArray(g.vao); if (!c.shape) gl.vertexAttrib4f(0, 0, 0, 0, 0); gl.drawArrays(gl.POINTS, 0, Math.floor(Math.min(g.n, c.n || g.n) * part)); } }
    if (this.sparkAt && all) { this.use(this.p.spark); gl.bindVertexArray(this.sparks.vao); gl.drawArrays(gl.POINTS, 0, Math.min(MAX.sparks, this.sparkAt)); }
    for (const [D, p, mode] of [[this.dots, this.p.glow, gl.POINTS], [this.ribs, this.p.rib, gl.TRIANGLE_STRIP]]) if (D.n) { this.use(p); gl.bindVertexArray(D.vao); gl.drawArrays(mode, 0, D.n); } if (!all) return; const u = this.use(this.p.sign); gl.uniform1i(u.u_pass, 1); gl.bindVertexArray(this.signs.vao); gl.drawElementsInstanced(gl.TRIANGLES, 6, gl.UNSIGNED_INT, 0, this.signN); this.use(this.p.glass); this.all(this.clear); }
  /* the people, over the sky. Their edge is soft, and the fourth number of the picture gets their distance, for the lens */
  people() { const gl = this.gl; if (!this.men.length) return; const u = this.use(this.p.man); gl.bindVertexArray(this.cube.vao); gl.depthMask(true); gl.enable(gl.BLEND); gl.enable(gl.CULL_FACE); gl.cullFace(this.cullSide ?? gl.BACK); for (const m of this.men) { const p = bend([m.at[0], m.base + 45 * m.at[2], m.at[1]]), d = V.len(V.sub(p, this.eye)); gl.blendColor(0, 0, 0, d); const free = gl.getParameter ? this.freeBlend ??= gl.getParameter(gl.BLEND_COLOR)?.[3] > 1.5 : false; gl.blendFuncSeparate(gl.ONE, gl.ONE_MINUS_SRC_ALPHA, free ? gl.CONSTANT_ALPHA : gl.ZERO, free ? gl.ONE_MINUS_SRC_ALPHA : gl.ONE); gl.uniform1f(u.u_base, m.base); gl.uniform4fv(u.u_at, m.at); gl.uniform4fv(u.u_mv, m.mv); gl.uniform4fv(u.u_mc, m.mc); gl.uniform4fv(u.u_j, m.j); gl.uniform2fv(u.u_hd, m.hd); gl.uniform1f(u.u_tan1, this.tan[1]); gl.drawElements(gl.TRIANGLES, this.cube.n, gl.UNSIGNED_INT, 0); } gl.disable(gl.CULL_FACE); gl.disable(gl.BLEND); gl.depthMask(false); }
  scene(f, part) {
    const gl = this.gl, near = f.fog[3] > .0004, add = () => { gl.enable(gl.BLEND); gl.blendFuncSeparate(gl.ONE, gl.ONE, gl.ZERO, gl.ONE); }; this.f0 = f; this.flip = 1; gl.disable(gl.BLEND); gl.disable(gl.DEPTH_TEST); gl.depthMask(true); gl.clearColor(f.fog[0] * 1.15, f.fog[1] * 1.15, f.fog[2] * 1.15, 1); gl.clear(gl.DEPTH_BUFFER_BIT | (f.mirror > .02 && this.q < 3 ? gl.COLOR_BUFFER_BIT : 0)); gl.enable(gl.DEPTH_TEST); gl.depthFunc(gl.LEQUAL); gl.depthMask(true); const ground = pass => { const u = this.use(this.p.land); gl.uniform1i(u.u_pass, pass); gl.bindVertexArray(this.land.vao); gl.drawElements(gl.TRIANGLES, this.land.n, gl.UNSIGNED_INT, 0); };
    if (f.mirror > .02 && this.q < 3) { this.flip = -1; this.bodies(near); gl.depthMask(false); add(); this.lights(part, false); this.flip = 1; gl.depthMask(true); gl.clear(gl.DEPTH_BUFFER_BIT); gl.enable(gl.BLEND); gl.blendFuncSeparate(gl.ZERO, gl.SRC_COLOR, gl.ZERO, gl.ONE); ground(1); gl.blendFuncSeparate(gl.ONE, gl.ONE, gl.ONE, gl.ZERO); ground(0); gl.disable(gl.BLEND); this.bodies(near); } else { this.bodies(near); ground(0); }
    this.screens(); /* the sky last, so that it is only computed where nothing stands in front of it */
    gl.depthMask(false); this.use(this.p.space); gl.bindVertexArray(this.none); gl.drawArrays(gl.TRIANGLES, 0, 3);
    this.people(); /* light only adds up, so its order does not matter */
    add(); gl.depthMask(false); this.lights(part, true); gl.disable(gl.BLEND); gl.depthMask(true);
  }
  /* f: time, dawn, gold (the sunrise at the end), threat, pulse, net, aurora, sun, lights [[x, y, z, radius, r, g, b]], rings [[x, z, r, width, r, g, b, a]], districts [[x, z, r, mode, r, g, b, a]], zones [[x, z, from, to, how dark, ragged, message, traffic]], cracks [[x, z, r, how much, r, g, b]], shocks [[x, y, r, k]], fade, white, ca, fog [r, g, b, how thick], ray [radius, how much], mirror, lens [distance, how much], views: several cameras in one picture [{ rect [x, y, w, h], eye, look, fov, up, fog }] */
  draw(f) {
    const gl = this.gl; this.f0 = f; this.size(); const pack = (n, a, b, list) => { const x = new Float32Array(n * a), y = new Float32Array(n * b); list.slice(0, n).forEach((l, i) => { for (let k = 0; k < a; k++) x[i * a + k] = l[k]; for (let k = 0; k < b; k++) y[i * b + k] = l[a + k]; }); return [x, y]; }; [this.lp, this.lc] = pack(NL, 4, 3, f.lights); [this.rg, this.rc] = pack(NR, 4, 4, f.rings); [this.ck, this.cc] = pack(NK, 4, 3, f.cracks || []); [this.dp, this.dc] = pack(ND, 4, 4, f.districts); [this.zn, this.za] = pack(NZ, 4, 4, f.zones || []); const ST = this.steps()[this.q], part = ST[2];
    if (this.stateNew) { this.put(this.texState, this.state); this.stateNew = false; } this.put(this.texSpine, this.spine); this.put(this.texTube, this.tube); const up = (D, n) => { if (D.n) { gl.bindBuffer(gl.ARRAY_BUFFER, D.b); gl.bufferSubData(gl.ARRAY_BUFFER, 0, D.data, 0, D.n * n); } }; up(this.dots, 8); up(this.ribs, 14); for (const set of [this.solid, this.clear]) for (const k in set) up(set[k], STRIDE); if (this.sparkNew) { gl.bindBuffer(gl.ARRAY_BUFFER, this.sparks.b); gl.bufferSubData(gl.ARRAY_BUFFER, 0, this.sparks.data); this.sparkNew = false; }
    gl.bindFramebuffer(gl.FRAMEBUFFER, this.ms || this.full.f); gl.disable(gl.CULL_FACE); gl.clearDepth(1); gl.enable(gl.SCISSOR_TEST); const main = [this.eye, this.look, this.fov, this.up];
    if (!f.views) this.half = 0; if (f.views) { /* twelve cameras: six of them in every picture, the other six in the next one */ const first = !this.half || this.was !== this.W * 9999 + this.H; this.was = this.W * 9999 + this.H; this.half = (this.half || 0) + 1; if (first) { gl.scissor(0, 0, this.W, this.H); gl.clearColor(0, 0, 0, 1); gl.clear(gl.COLOR_BUFFER_BIT); } for (const [i, v] of f.views.entries()) { if (!first && (i + (i >> 2) + this.half) % 2) continue; const [x, y, w, h] = v.rect, X = Math.round(x * this.W), Y = Math.round((1 - y - h) * this.H); this.vw = Math.round(w * this.W); this.vh = Math.round(h * this.H); gl.viewport(X, Y, this.vw, this.vh); gl.scissor(X, Y, this.vw, this.vh); this.camera(v.eye, v.look, v.fov, v.up, this.vw / this.vh); this.scene({ ...f, ...v, mirror: 0 }, part * .55); } this.camera(...main); } else { this.vw = this.W; this.vh = this.H; gl.viewport(0, 0, this.W, this.H); gl.scissor(0, 0, this.W, this.H); this.scene(f, part); }
    gl.disable(gl.SCISSOR_TEST); gl.viewport(0, 0, this.W, this.H);
    gl.disable(gl.DEPTH_TEST); if (this.ms) { gl.bindFramebuffer(gl.READ_FRAMEBUFFER, this.ms); gl.bindFramebuffer(gl.DRAW_FRAMEBUFFER, this.full.f); gl.blitFramebuffer(0, 0, this.W, this.H, 0, 0, this.W, this.H, gl.COLOR_BUFFER_BIT, gl.NEAREST); if (!f.views) gl.invalidateFramebuffer?.(gl.READ_FRAMEBUFFER, [gl.COLOR_ATTACHMENT0, gl.DEPTH_ATTACHMENT]); }
    gl.bindVertexArray(this.none); gl.disable(gl.BLEND); const pass = (p, src, dst, set) => { gl.bindFramebuffer(gl.FRAMEBUFFER, dst ? dst.f : null); gl.viewport(0, 0, dst ? dst.w : this.W, dst ? dst.h : this.H); gl.useProgram(p.p); gl.activeTexture(gl.TEXTURE0); gl.bindTexture(gl.TEXTURE_2D, src.t); gl.uniform1i(p.u.u_t, 0); if (p.u.u_px) gl.uniform2f(p.u.u_px, 1 / src.w, 1 / src.h); set?.(p.u); gl.drawArrays(gl.TRIANGLES, 0, 3); }; let src = this.full; this.down.forEach((d, i) => { pass(this.p.down, src, d, u => gl.uniform1f(u.u_first, i ? 0 : 1)); src = d; });
    const lens = f.lens && !f.views && f.lens[1] > .01 && this.q < 4; if (lens) { let a = this.full; for (const d of [this.soft1, this.soft2, this.soft3]) { pass(this.p.down, a, d, u => gl.uniform1f(u.u_first, 0)); a = d; } pass(this.p.up, this.soft3, this.soft2, u => gl.uniform1f(u.u_k, 1)); }
    gl.enable(gl.BLEND); gl.blendFunc(gl.ONE, gl.ONE); for (let i = this.down.length - 1; i > 0; i--) pass(this.p.up, this.down[i], this.down[i - 1], u => gl.uniform1f(u.u_k, .82)); gl.disable(gl.BLEND);
    pass(this.p.last, this.full, null, u => { gl.activeTexture(gl.TEXTURE1); gl.bindTexture(gl.TEXTURE_2D, this.down[0].t); gl.uniform1i(u.u_b, 1); for (const [n, t, k] of [['u_s1', this.soft1, 2], ['u_s2', this.soft2, 3]]) { gl.activeTexture(gl.TEXTURE0 + k); gl.bindTexture(gl.TEXTURE_2D, t.t); gl.uniform1i(u[n], k); } gl.activeTexture(gl.TEXTURE0); gl.uniform2f(u.u_lens, lens ? f.lens[0] : 1, lens ? f.lens[1] : 0); gl.uniform1f(u.u_time, f.time); gl.uniform1f(u.u_fade, f.fade); gl.uniform1f(u.u_white, f.white); gl.uniform1f(u.u_asp, this.W / this.H); gl.uniform1f(u.u_bloom, .20); gl.uniform1f(u.u_ca, f.ca); const s = new Float32Array(12); f.shocks.slice(-3).forEach((x, i) => s.set(x, i * 4)); gl.uniform4fv(u.u_shock, s); }); gl.bindVertexArray(null);
  }
};
})();
